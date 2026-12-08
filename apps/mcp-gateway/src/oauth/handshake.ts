import { assertValidPluginSlug, isValidPluginSlug, type IStorageDriver } from '@mcphub/core';
import type { Context, Hono } from 'hono';
import { parseAppBaseUrl, resolvePublicUrl } from '../config.js';
import type { ICimdValidator } from './cimd.js';
import {
  ClientResolutionError,
  resolveOAuthClient,
  type ResolvedOAuthClient,
} from './client-resolver.js';
import {
  generateOpaqueToken,
  hashOpaqueToken,
  isValidCodeChallengeS256,
  isValidCodeVerifier,
  verifyCodeChallengeS256,
} from './pkce.js';

export const AUTH_CODE_TTL_SECONDS = 120;
export const AUTHORIZE_MAX_STATE_LENGTH = 4096;
export const AUTHORIZE_MAX_SCOPE_LENGTH = 1024;
export const TOKEN_MAX_PAYLOAD_BYTES = 8 * 1024;
export const ACCESS_TOKEN_TTL_SECONDS = 3600;
export const DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 30 * 86_400;
export const MIN_REFRESH_TOKEN_TTL_SECONDS = 3600;
export const MAX_REFRESH_TOKEN_TTL_SECONDS = 60 * 86_400;
export const MAX_REFRESH_TOKEN_LENGTH = 512;

const MAX_URL_LENGTH = 2048;
const MAX_AUTH_CODE_LENGTH = 512;
const DEFAULT_OPAQUE_TOKEN_BYTES = 32;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const RFC6749_SCOPE_TOKEN_RE = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const RESOURCE_PATHNAME_RE = /^\/([a-z0-9-]+)\/mcp$/;
const BASIC_AUTH_HEADER_RE = /^Basic\s+([A-Za-z0-9+/=]+)$/i;

/** Discriminated error codes emitted by RFC 8707 `resource` indicator resolution. */
export type OAuthResourceErrorCode = 'invalid_request' | 'invalid_target';

/** Validation error thrown when resolving an RFC 8707 `resource` indicator against `APP_BASE_URL`. */
export class OAuthResourceError extends Error {
  override readonly name = 'OAuthResourceError';
  readonly code: OAuthResourceErrorCode;

  constructor(code: OAuthResourceErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

/** Resolved RFC 8707 plugin target anchored to the gateway's authoritative `APP_BASE_URL`. */
export interface ResolvedResourceTarget {
  readonly pluginSlug: string;
  readonly resourceUri: string;
}

/** OAuth 2.1 §4.1.2.1 error codes returned on authorization redirects. */
export type OAuthAuthorizeErrorCode =
  | 'invalid_request'
  | 'unauthorized_client'
  | 'access_denied'
  | 'unsupported_response_type'
  | 'invalid_scope'
  | 'server_error'
  | 'temporarily_unavailable'
  | 'invalid_target';

/** OAuth 2.1 §5.2 error codes returned by `POST /oauth/token`. */
export type OAuthTokenErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'invalid_scope'
  | 'unsupported_grant_type'
  | 'invalid_target'
  | 'server_error'
  | 'server_misconfigured';

/** Fully validated OAuth 2.1 PKCE `S256` authorization request passed to `authorizeHandler`. */
export interface ValidatedAuthorizeRequest {
  readonly client: ResolvedOAuthClient;
  readonly redirectUri: string;
  readonly pluginSlug: string;
  readonly resourceUri: string;
  readonly codeChallenge: string;
  readonly codeChallengeMethod: 'S256';
  readonly scope: string;
  readonly state?: string;
}

/** Context supplied to the interactive SSO / consent handler (`TSK-02.7` seam). */
export interface OAuthAuthorizeHandlerContext {
  readonly request: Request;
  readonly appBaseUrl: string;
  readonly storage: IStorageDriver;
  readonly authorizeRequest: ValidatedAuthorizeRequest;
  readonly now: () => number;
}

/** Pluggable interactive authorization / consent handler mounted by `TSK-02.7`. */
export type OAuthAuthorizeHandler = (
  context: OAuthAuthorizeHandlerContext,
) => Promise<Response> | Response;

/** Input parameters for minting and persisting a hashed PKCE `S256` authorization code. */
export interface IssueAuthorizationCodeInput {
  readonly storage: IStorageDriver;
  readonly userId: string;
  readonly authorizeRequest: ValidatedAuthorizeRequest;
  readonly now?: () => number;
  readonly ttlSeconds?: number;
  readonly generateCode?: () => string;
}

/** Configuration options for mounting `GET /oauth/authorize` and `POST /oauth/token`. */
export interface OAuthHandshakeRoutesOptions {
  readonly appBaseUrl?: string | undefined;
  readonly storage?: IStorageDriver | undefined;
  readonly cimdValidator: ICimdValidator;
  readonly scopesSupported?: readonly string[] | undefined;
  readonly defaultPluginSlug?: string | undefined;
  readonly authorizeHandler?: OAuthAuthorizeHandler | undefined;
  readonly now?: (() => number) | undefined;
  readonly accessTokenTtlSeconds?: number | undefined;
  readonly generateAccessToken?: (() => string) | undefined;
  readonly refreshTokenTtlSeconds?: number | undefined;
  readonly generateRefreshToken?: (() => string) | undefined;
  readonly generateFamilyId?: (() => string) | undefined;
}

type ResourceResolutionResult =
  | { readonly ok: true; readonly target: ResolvedResourceTarget }
  | { readonly ok: false; readonly code: OAuthResourceErrorCode; readonly message: string };

type BoundedFormParseResult =
  | { readonly ok: true; readonly params: URLSearchParams }
  | { readonly ok: false; readonly status: 400 | 413; readonly message: string };

type TokenClientIdResult =
  | { readonly ok: true; readonly clientId: string }
  | {
      readonly ok: false;
      readonly code: 'invalid_request' | 'invalid_client';
      readonly message: string;
    };

function tryResolveResourcePluginSlug(
  resourceParam: string | undefined,
  normalizedBaseUrl: string,
  defaultPluginSlug?: string,
): ResourceResolutionResult {
  if (
    resourceParam === undefined ||
    (defaultPluginSlug !== undefined &&
      (resourceParam === normalizedBaseUrl || resourceParam === `${normalizedBaseUrl}/`))
  ) {
    if (defaultPluginSlug !== undefined) {
      return {
        ok: true,
        target: {
          pluginSlug: defaultPluginSlug,
          resourceUri: resolvePublicUrl(normalizedBaseUrl, `/${defaultPluginSlug}/mcp`),
        },
      };
    }

    return {
      ok: false,
      code: 'invalid_request',
      message: 'resource parameter is required',
    };
  }

  if (
    resourceParam.length === 0 ||
    resourceParam.length > MAX_URL_LENGTH ||
    /\s/.test(resourceParam) ||
    CONTROL_CHAR_RE.test(resourceParam) ||
    resourceParam.includes('\\')
  ) {
    return {
      ok: false,
      code: 'invalid_target',
      message: 'Invalid resource indicator',
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(resourceParam);
  } catch {
    return {
      ok: false,
      code: 'invalid_target',
      message: 'Invalid resource indicator',
    };
  }

  if (
    parsed.username.length > 0 ||
    parsed.password.length > 0 ||
    parsed.search.length > 0 ||
    parsed.hash.length > 0 ||
    parsed.origin !== normalizedBaseUrl ||
    resourceParam !== parsed.href
  ) {
    return {
      ok: false,
      code: 'invalid_target',
      message: 'Invalid resource indicator',
    };
  }

  const match = RESOURCE_PATHNAME_RE.exec(parsed.pathname);
  if (match === null || !isValidPluginSlug(match[1]!)) {
    return {
      ok: false,
      code: 'invalid_target',
      message: 'Resource must target /<plugin_slug>/mcp',
    };
  }

  return {
    ok: true,
    target: {
      pluginSlug: match[1]!,
      resourceUri: parsed.href,
    },
  };
}

/**
 * Resolves an RFC 8707 `resource` indicator strictly against `APP_BASE_URL` into a
 * validated `pluginSlug` and canonical resource URI (`https://<host>/<slug>/mcp`).
 */
export function resolveResourcePluginSlug(
  resourceParam: string | undefined,
  appBaseUrl: string,
  defaultPluginSlug?: string,
): ResolvedResourceTarget {
  const normalizedBaseUrl = parseAppBaseUrl(appBaseUrl);
  const result = tryResolveResourcePluginSlug(resourceParam, normalizedBaseUrl, defaultPluginSlug);
  if (!result.ok) {
    throw new OAuthResourceError(result.code, result.message);
  }
  return result.target;
}

/**
 * Builds an OAuth 2.1 §4.1.2.1 `302 Found` error redirect with `Cache-Control: no-store`,
 * preserving any pre-existing query parameters on `redirectUri`.
 */
export function buildAuthorizeErrorRedirect(
  redirectUri: string,
  error: OAuthAuthorizeErrorCode,
  errorDescription: string,
  state?: string,
): Response {
  const redirectUrl = new URL(redirectUri);
  redirectUrl.searchParams.set('error', error);
  redirectUrl.searchParams.set('error_description', errorDescription);
  if (state !== undefined) {
    redirectUrl.searchParams.set('state', state);
  }

  return new Response(null, {
    status: 302,
    headers: {
      location: redirectUrl.toString(),
      'cache-control': 'no-store',
    },
  });
}

/**
 * Generates an opaque authorization code, persists only its SHA-256 hash (`codeHash`),
 * and returns a `302 Found` redirect with `code` (and `state` when present).
 */
export async function issueAuthorizationCode(
  input: IssueAuthorizationCodeInput,
): Promise<Response> {
  if (input.userId.length === 0) {
    throw new RangeError('userId must be a non-empty string');
  }

  const ttlSeconds = input.ttlSeconds ?? AUTH_CODE_TTL_SECONDS;
  if (!Number.isSafeInteger(ttlSeconds) || ttlSeconds < 1 || ttlSeconds > 600) {
    throw new RangeError('Authorization code ttlSeconds must be an integer between 1 and 600');
  }

  const nowMs = (input.now ?? Date.now)();
  const createdAt = new Date(nowMs).toISOString();
  const expiresAt = new Date(nowMs + ttlSeconds * 1000).toISOString();
  const rawCode = (input.generateCode ?? (() => generateOpaqueToken(DEFAULT_OPAQUE_TOKEN_BYTES)))();
  const codeHash = await hashOpaqueToken(rawCode);

  const { authorizeRequest } = input;
  await input.storage.saveAuthCode({
    codeHash,
    clientId: authorizeRequest.client.clientId,
    userId: input.userId,
    pluginSlug: authorizeRequest.pluginSlug,
    redirectUri: authorizeRequest.redirectUri,
    codeChallenge: authorizeRequest.codeChallenge,
    codeChallengeMethod: 'S256',
    scope: authorizeRequest.scope,
    expiresAt,
    createdAt,
  });

  const redirectUrl = new URL(authorizeRequest.redirectUri);
  redirectUrl.searchParams.set('code', rawCode);
  if (authorizeRequest.state !== undefined) {
    redirectUrl.searchParams.set('state', authorizeRequest.state);
  }

  return new Response(null, {
    status: 302,
    headers: {
      location: redirectUrl.toString(),
      'cache-control': 'no-store',
    },
  });
}

function isValidTokenClientIdSyntax(value: string): boolean {
  return (
    value.length > 0 &&
    value.length <= MAX_URL_LENGTH &&
    !/\s/.test(value) &&
    !CONTROL_CHAR_RE.test(value)
  );
}

function isValidTokenRedirectUriSyntax(value: string): boolean {
  return (
    value.length > 0 &&
    value.length <= MAX_URL_LENGTH &&
    !/\s/.test(value) &&
    !CONTROL_CHAR_RE.test(value) &&
    !value.includes('#')
  );
}

function isValidScopeSyntax(rawScope: string, scopesSupportedSet?: ReadonlySet<string>): boolean {
  if (rawScope.length === 0 || rawScope.length > AUTHORIZE_MAX_SCOPE_LENGTH) {
    return false;
  }

  for (const token of rawScope.split(' ')) {
    if (
      !RFC6749_SCOPE_TOKEN_RE.test(token) ||
      (scopesSupportedSet !== undefined && !scopesSupportedSet.has(token))
    ) {
      return false;
    }
  }

  return true;
}

async function cancelRequestBody(request: Request): Promise<void> {
  if (request.body !== null) {
    await request.body.cancel();
  }
}

async function readBoundedTokenForm(request: Request): Promise<BoundedFormParseResult> {
  const rawContentType = request.headers.get('content-type');
  const mediaType =
    rawContentType === null ? '' : rawContentType.split(';', 1)[0]!.trim().toLowerCase();
  if (mediaType !== 'application/x-www-form-urlencoded') {
    await cancelRequestBody(request);
    return {
      ok: false,
      status: 400,
      message: 'Content-Type must be application/x-www-form-urlencoded',
    };
  }

  const rawContentLength = request.headers.get('content-length');
  if (rawContentLength !== null) {
    const trimmedLength = rawContentLength.trim();
    if (/^\d+$/.test(trimmedLength) && Number(trimmedLength) > TOKEN_MAX_PAYLOAD_BYTES) {
      await cancelRequestBody(request);
      return {
        ok: false,
        status: 413,
        message: 'Token payload exceeds maximum allowed size',
      };
    }
  }

  if (request.body === null) {
    return {
      ok: false,
      status: 400,
      message: 'Token request body is empty',
    };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  while (true) {
    let result: ReadableStreamReadResult<Uint8Array>;
    try {
      result = await reader.read();
    } catch {
      return {
        ok: false,
        status: 400,
        message: 'Failed to read token request payload',
      };
    }

    if (result.done) {
      break;
    }

    if (totalBytes + result.value.byteLength > TOKEN_MAX_PAYLOAD_BYTES) {
      await reader.cancel();
      return {
        ok: false,
        status: 413,
        message: 'Token payload exceeds maximum allowed size',
      };
    }

    chunks.push(result.value);
    totalBytes += result.value.byteLength;
  }

  const bytes = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, offset);
    offset += chunk.byteLength;
  }

  let bodyText: string;
  try {
    bodyText = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return {
      ok: false,
      status: 400,
      message: 'Request body must be valid UTF-8',
    };
  }

  const params = new URLSearchParams(bodyText);
  for (const key of params.keys()) {
    if (params.getAll(key).length > 1) {
      return {
        ok: false,
        status: 400,
        message: 'Duplicate form parameter',
      };
    }
  }

  return { ok: true, params };
}

function resolveTokenClientId(request: Request, params: URLSearchParams): TokenClientIdResult {
  const authHeader = request.headers.get('authorization');

  if (authHeader !== null) {
    if (params.has('client_id') || params.has('client_secret')) {
      return {
        ok: false,
        code: 'invalid_request',
        message: 'Multiple client authentication methods are not allowed',
      };
    }

    const match = BASIC_AUTH_HEADER_RE.exec(authHeader.trim());
    if (match === null) {
      return {
        ok: false,
        code: 'invalid_request',
        message: 'Malformed Authorization header',
      };
    }

    let decodedCredentials: string;
    try {
      const binary = atob(match[1]!);
      const bytes = new Uint8Array(binary.length);
      for (let i = 0; i < binary.length; i += 1) {
        bytes[i] = binary.charCodeAt(i);
      }
      decodedCredentials = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      return {
        ok: false,
        code: 'invalid_request',
        message: 'Malformed Basic authorization credentials',
      };
    }

    const colonIndex = decodedCredentials.indexOf(':');
    if (colonIndex === -1) {
      return {
        ok: false,
        code: 'invalid_request',
        message: 'Malformed Basic authorization credentials',
      };
    }

    let decodedClientId: string;
    let decodedSecret: string;
    try {
      decodedClientId = decodeURIComponent(decodedCredentials.slice(0, colonIndex));
      decodedSecret = decodeURIComponent(decodedCredentials.slice(colonIndex + 1));
    } catch {
      return {
        ok: false,
        code: 'invalid_request',
        message: 'Malformed Basic authorization credentials',
      };
    }

    if (decodedSecret.length > 0) {
      return {
        ok: false,
        code: 'invalid_client',
        message: 'Public PKCE clients must not supply client_secret',
      };
    }

    if (!isValidTokenClientIdSyntax(decodedClientId)) {
      return {
        ok: false,
        code: 'invalid_client',
        message: 'Invalid client_id',
      };
    }

    return { ok: true, clientId: decodedClientId };
  }

  if (params.has('client_secret')) {
    return {
      ok: false,
      code: 'invalid_client',
      message: 'Public PKCE clients must not supply client_secret',
    };
  }

  const formClientId = params.get('client_id');
  if (formClientId === null || !isValidTokenClientIdSyntax(formClientId)) {
    return {
      ok: false,
      code: 'invalid_request',
      message: 'Valid client_id is required',
    };
  }

  return { ok: true, clientId: formClientId };
}

function tokenJson(c: Context, body: unknown, status: 200 | 400 | 413 | 500 | 503): Response {
  c.header('cache-control', 'no-store');
  c.header('pragma', 'no-cache');
  return c.json(body, status);
}

function tokenError(
  c: Context,
  status: 400 | 413 | 500 | 503,
  error: OAuthTokenErrorCode,
  errorDescription: string,
): Response {
  return tokenJson(c, { error, error_description: errorDescription }, status);
}

/**
 * Registers OAuth 2.1 PKCE `S256` handshake routes (`GET /oauth/authorize` and
 * `POST /oauth/token`) on a Hono gateway app, failing closed when `APP_BASE_URL`
 * or `storage` is unconfigured.
 */
export function registerOAuthHandshakeRoutes(
  app: Hono,
  options: OAuthHandshakeRoutesOptions,
): void {
  const normalizedBaseUrl =
    options.appBaseUrl !== undefined ? parseAppBaseUrl(options.appBaseUrl) : undefined;
  if (options.defaultPluginSlug !== undefined) {
    assertValidPluginSlug(options.defaultPluginSlug);
  }

  const storage = options.storage;
  const cimdValidator = options.cimdValidator;
  const defaultPluginSlug = options.defaultPluginSlug;
  const authorizeHandler = options.authorizeHandler;
  const now = options.now ?? Date.now;
  const accessTokenTtlSeconds = options.accessTokenTtlSeconds ?? ACCESS_TOKEN_TTL_SECONDS;
  const generateAccessToken =
    options.generateAccessToken ?? (() => generateOpaqueToken(DEFAULT_OPAQUE_TOKEN_BYTES));
  const refreshTokenTtlSeconds =
    options.refreshTokenTtlSeconds ?? DEFAULT_REFRESH_TOKEN_TTL_SECONDS;
  if (
    !Number.isSafeInteger(refreshTokenTtlSeconds) ||
    refreshTokenTtlSeconds < MIN_REFRESH_TOKEN_TTL_SECONDS ||
    refreshTokenTtlSeconds > MAX_REFRESH_TOKEN_TTL_SECONDS
  ) {
    throw new RangeError(
      `Refresh token ttlSeconds must be an integer between ${MIN_REFRESH_TOKEN_TTL_SECONDS} and ${MAX_REFRESH_TOKEN_TTL_SECONDS}`,
    );
  }
  const generateRefreshToken =
    options.generateRefreshToken ?? (() => generateOpaqueToken(DEFAULT_OPAQUE_TOKEN_BYTES));
  const generateFamilyId = options.generateFamilyId ?? (() => crypto.randomUUID());
  const scopesSupportedSet =
    options.scopesSupported !== undefined && options.scopesSupported.length > 0
      ? new Set(options.scopesSupported)
      : undefined;

  app.get('/oauth/authorize', async (c) => {
    c.header('cache-control', 'no-store');

    if (normalizedBaseUrl === undefined) {
      return c.json(
        {
          error: 'server_misconfigured',
          error_description: 'APP_BASE_URL is not configured',
        },
        503,
      );
    }

    if (storage === undefined) {
      return c.json(
        {
          error: 'server_misconfigured',
          error_description: 'Storage driver is not configured',
        },
        503,
      );
    }

    const searchParams = new URL(c.req.url).searchParams;
    const clientIds = searchParams.getAll('client_id');
    const redirectUris = searchParams.getAll('redirect_uri');

    if (clientIds.length > 1 || redirectUris.length > 1) {
      return c.json(
        {
          error: 'invalid_request',
          error_description: 'Duplicate client_id or redirect_uri parameter',
        },
        400,
      );
    }

    const clientId = clientIds[0];
    const redirectUri = redirectUris[0];
    if (
      clientId === undefined ||
      clientId.length === 0 ||
      redirectUri === undefined ||
      redirectUri.length === 0
    ) {
      return c.json(
        {
          error: 'invalid_request',
          error_description: 'client_id and redirect_uri are required',
        },
        400,
      );
    }

    let resolvedClient: ResolvedOAuthClient;
    try {
      resolvedClient = await resolveOAuthClient(clientId, redirectUri, {
        storage,
        cimdValidator,
      });
    } catch (error) {
      if (error instanceof ClientResolutionError && error.code !== 'server_error') {
        return c.json(
          {
            error: error.code,
            error_description: error.message,
          },
          400,
        );
      }

      return c.json(
        {
          error: 'server_error',
          error_description: 'Failed to resolve OAuth client',
        },
        500,
      );
    }

    const states = searchParams.getAll('state');
    let validatedState: string | undefined;
    if (states.length > 1) {
      return buildAuthorizeErrorRedirect(
        resolvedClient.redirectUri,
        'invalid_request',
        'Invalid state parameter',
      );
    }
    if (states.length === 1) {
      const candidateState = states[0]!;
      if (
        candidateState.length === 0 ||
        candidateState.length > AUTHORIZE_MAX_STATE_LENGTH ||
        CONTROL_CHAR_RE.test(candidateState)
      ) {
        return buildAuthorizeErrorRedirect(
          resolvedClient.redirectUri,
          'invalid_request',
          'Invalid state parameter',
        );
      }
      validatedState = candidateState;
    }

    for (const key of searchParams.keys()) {
      if (searchParams.getAll(key).length > 1) {
        return buildAuthorizeErrorRedirect(
          resolvedClient.redirectUri,
          'invalid_request',
          'Duplicate query parameter',
          validatedState,
        );
      }
    }

    const responseType = searchParams.get('response_type');
    if (responseType === null) {
      return buildAuthorizeErrorRedirect(
        resolvedClient.redirectUri,
        'invalid_request',
        'response_type is required',
        validatedState,
      );
    }
    if (responseType !== 'code') {
      return buildAuthorizeErrorRedirect(
        resolvedClient.redirectUri,
        'unsupported_response_type',
        'Only response_type=code is supported',
        validatedState,
      );
    }

    const codeChallengeMethod = searchParams.get('code_challenge_method');
    if (codeChallengeMethod !== 'S256') {
      return buildAuthorizeErrorRedirect(
        resolvedClient.redirectUri,
        'invalid_request',
        'PKCE S256 is required',
        validatedState,
      );
    }

    const codeChallenge = searchParams.get('code_challenge');
    if (codeChallenge === null || !isValidCodeChallengeS256(codeChallenge)) {
      return buildAuthorizeErrorRedirect(
        resolvedClient.redirectUri,
        'invalid_request',
        'Valid PKCE S256 code_challenge is required',
        validatedState,
      );
    }

    const resourceResult = tryResolveResourcePluginSlug(
      searchParams.get('resource') ?? undefined,
      normalizedBaseUrl,
      defaultPluginSlug,
    );
    if (!resourceResult.ok) {
      return buildAuthorizeErrorRedirect(
        resolvedClient.redirectUri,
        resourceResult.code,
        resourceResult.message,
        validatedState,
      );
    }

    const rawScope = searchParams.get('scope');
    let scope = '';
    if (rawScope !== null) {
      if (!isValidScopeSyntax(rawScope, scopesSupportedSet)) {
        return buildAuthorizeErrorRedirect(
          resolvedClient.redirectUri,
          'invalid_scope',
          'Invalid or unsupported scope',
          validatedState,
        );
      }
      scope = rawScope;
    }

    const authorizeRequest: ValidatedAuthorizeRequest = {
      client: resolvedClient,
      redirectUri: resolvedClient.redirectUri,
      pluginSlug: resourceResult.target.pluginSlug,
      resourceUri: resourceResult.target.resourceUri,
      codeChallenge,
      codeChallengeMethod: 'S256',
      scope,
      ...(validatedState !== undefined ? { state: validatedState } : {}),
    };

    if (authorizeHandler === undefined) {
      return buildAuthorizeErrorRedirect(
        resolvedClient.redirectUri,
        'access_denied',
        'Interactive authorization handler is not configured',
        validatedState,
      );
    }

    try {
      return await authorizeHandler({
        request: c.req.raw,
        appBaseUrl: normalizedBaseUrl,
        storage,
        authorizeRequest,
        now,
      });
    } catch {
      return buildAuthorizeErrorRedirect(
        resolvedClient.redirectUri,
        'server_error',
        'Authorization failed',
        validatedState,
      );
    }
  });

  app.post('/oauth/token', async (c) => {
    if (normalizedBaseUrl === undefined) {
      return tokenError(c, 503, 'server_misconfigured', 'APP_BASE_URL is not configured');
    }

    if (storage === undefined) {
      return tokenError(c, 503, 'server_misconfigured', 'Storage driver is not configured');
    }

    const parsedForm = await readBoundedTokenForm(c.req.raw);
    if (!parsedForm.ok) {
      return tokenError(c, parsedForm.status, 'invalid_request', parsedForm.message);
    }

    const { params } = parsedForm;
    const clientResolution = resolveTokenClientId(c.req.raw, params);
    if (!clientResolution.ok) {
      return tokenError(c, 400, clientResolution.code, clientResolution.message);
    }

    const grantType = params.get('grant_type');
    if (grantType === null) {
      return tokenError(c, 400, 'invalid_request', 'grant_type is required');
    }

    if (grantType === 'refresh_token') {
      const rawRefreshToken = params.get('refresh_token');
      if (
        rawRefreshToken === null ||
        rawRefreshToken.length === 0 ||
        rawRefreshToken.length > MAX_REFRESH_TOKEN_LENGTH ||
        /\s/.test(rawRefreshToken) ||
        CONTROL_CHAR_RE.test(rawRefreshToken)
      ) {
        return tokenError(c, 400, 'invalid_request', 'Valid refresh_token is required');
      }

      const rawScope = params.get('scope');
      if (rawScope !== null && !isValidScopeSyntax(rawScope, scopesSupportedSet)) {
        return tokenError(c, 400, 'invalid_scope', 'Invalid or unsupported scope');
      }

      const resourceParam = params.get('resource');
      let expectedPluginSlug: string | undefined;
      if (resourceParam !== null) {
        const resourceResult = tryResolveResourcePluginSlug(
          resourceParam,
          normalizedBaseUrl,
          defaultPluginSlug,
        );
        if (!resourceResult.ok) {
          return tokenError(c, 400, 'invalid_target', resourceResult.message);
        }
        expectedPluginSlug = resourceResult.target.pluginSlug;
      }

      try {
        const nowMs = now();
        const nowIso = new Date(nowMs).toISOString();
        const tokenHash = await hashOpaqueToken(rawRefreshToken);

        const nextAccessToken = generateAccessToken();
        const nextAccessTokenHash = await hashOpaqueToken(nextAccessToken);
        const nextAccessTokenExpiresAt = new Date(
          nowMs + accessTokenTtlSeconds * 1000,
        ).toISOString();

        const nextRefreshToken = generateRefreshToken();
        const nextRefreshTokenHash = await hashOpaqueToken(nextRefreshToken);
        const nextRefreshTokenExpiresAt = new Date(
          nowMs + refreshTokenTtlSeconds * 1000,
        ).toISOString();

        const rotation = await storage.rotateRefreshToken({
          tokenHash,
          clientId: clientResolution.clientId,
          nowIso,
          ...(expectedPluginSlug !== undefined ? { expectedPluginSlug } : {}),
          ...(rawScope !== null ? { requestedScope: rawScope } : {}),
          nextAccessTokenHash,
          nextAccessTokenExpiresAt,
          nextRefreshTokenHash,
          nextRefreshTokenExpiresAt,
        });

        switch (rotation.status) {
          case 'invalid':
            return tokenError(
              c,
              400,
              'invalid_grant',
              'Refresh token is invalid, expired, or revoked',
            );
          case 'reused':
            console.warn(
              JSON.stringify({
                ts: nowIso,
                level: 'warn',
                event: 'oauth_refresh_token_reuse_detected',
                client_id: rotation.clientId,
                plugin_slug: rotation.pluginSlug,
              }),
            );
            return tokenError(
              c,
              400,
              'invalid_grant',
              'Refresh token is invalid, expired, or revoked',
            );
          case 'invalid_target':
            return tokenError(
              c,
              400,
              'invalid_target',
              'Requested resource does not match authorized target',
            );
          case 'invalid_scope':
            return tokenError(
              c,
              400,
              'invalid_scope',
              'Requested scope exceeds originally granted scope',
            );
          case 'rotated':
            await storage.touchUserActivity(rotation.accessToken.userId, nowIso);
            return tokenJson(
              c,
              {
                access_token: nextAccessToken,
                token_type: 'Bearer',
                expires_in: accessTokenTtlSeconds,
                refresh_token: nextRefreshToken,
                ...(rotation.accessToken.scope.length > 0
                  ? { scope: rotation.accessToken.scope }
                  : {}),
              },
              200,
            );
        }
      } catch {
        return tokenError(c, 500, 'server_error', 'Token exchange failed');
      }
    }

    if (grantType !== 'authorization_code') {
      return tokenError(
        c,
        400,
        'unsupported_grant_type',
        'Only grant_type=authorization_code and grant_type=refresh_token are supported',
      );
    }

    const code = params.get('code');
    if (
      code === null ||
      code.length === 0 ||
      code.length > MAX_AUTH_CODE_LENGTH ||
      /\s/.test(code) ||
      CONTROL_CHAR_RE.test(code)
    ) {
      return tokenError(c, 400, 'invalid_request', 'Valid authorization code is required');
    }

    const redirectUri = params.get('redirect_uri');
    if (redirectUri === null || !isValidTokenRedirectUriSyntax(redirectUri)) {
      return tokenError(c, 400, 'invalid_request', 'Valid redirect_uri is required');
    }

    const codeVerifier = params.get('code_verifier');
    if (codeVerifier === null || !isValidCodeVerifier(codeVerifier)) {
      return tokenError(c, 400, 'invalid_request', 'Valid PKCE code_verifier is required');
    }

    try {
      const nowMs = now();
      const nowIso = new Date(nowMs).toISOString();
      const codeHash = await hashOpaqueToken(code);
      const consumed = await storage.consumeAuthCode(codeHash, nowIso);

      if (consumed === null) {
        return tokenError(
          c,
          400,
          'invalid_grant',
          'Authorization code is invalid, expired, or already used',
        );
      }

      if (
        consumed.clientId !== clientResolution.clientId ||
        consumed.redirectUri !== redirectUri ||
        consumed.codeChallengeMethod !== 'S256' ||
        !(await verifyCodeChallengeS256(codeVerifier, consumed.codeChallenge))
      ) {
        return tokenError(
          c,
          400,
          'invalid_grant',
          'Authorization code binding verification failed',
        );
      }

      const resourceParam = params.get('resource');
      if (resourceParam !== null) {
        const resourceResult = tryResolveResourcePluginSlug(
          resourceParam,
          normalizedBaseUrl,
          defaultPluginSlug,
        );
        if (!resourceResult.ok || resourceResult.target.pluginSlug !== consumed.pluginSlug) {
          return tokenError(
            c,
            400,
            'invalid_target',
            'Requested resource does not match authorized target',
          );
        }
      }

      const rawAccessToken = generateAccessToken();
      const accessTokenHash = await hashOpaqueToken(rawAccessToken);
      const accessTokenExpiresAt = new Date(nowMs + accessTokenTtlSeconds * 1000).toISOString();

      const rawRefreshToken = generateRefreshToken();
      const refreshTokenHash = await hashOpaqueToken(rawRefreshToken);
      const refreshTokenExpiresAt = new Date(nowMs + refreshTokenTtlSeconds * 1000).toISOString();
      const familyId = generateFamilyId();

      await storage.issueTokenGrant({
        accessTokenHash,
        accessTokenExpiresAt,
        refreshTokenHash,
        refreshTokenExpiresAt,
        familyId,
        userId: consumed.userId,
        clientId: consumed.clientId,
        pluginSlug: consumed.pluginSlug,
        scope: consumed.scope,
        createdAt: nowIso,
      });

      await storage.touchUserActivity(consumed.userId, nowIso);

      return tokenJson(
        c,
        {
          access_token: rawAccessToken,
          token_type: 'Bearer',
          expires_in: accessTokenTtlSeconds,
          refresh_token: rawRefreshToken,
          ...(consumed.scope.length > 0 ? { scope: consumed.scope } : {}),
        },
        200,
      );
    } catch {
      return tokenError(c, 500, 'server_error', 'Token exchange failed');
    }
  });
}
