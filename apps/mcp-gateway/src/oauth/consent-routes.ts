import {
  assertValidPluginSlug,
  createAesGcmCipher,
  sanitizeUpstreamText,
  type IAesGcmCipher,
  type IStorageDriver,
  type PluginLoginPrompt,
  type UpstreamValidationResult,
} from '@mcphub/core';
import type { Hono } from 'hono';
import { parseAppBaseUrl, resolvePublicUrl } from '../config.js';
import { createCimdValidator, type ICimdValidator } from './cimd.js';
import {
  ClientResolutionError,
  resolveOAuthClient,
  type ResolvedOAuthClient,
} from './client-resolver.js';
import {
  DEFAULT_LOGIN_PROMPT,
  applyPortalSecurityHeaders,
  createPortalHtmlResponse,
  renderConsentPage,
  renderLoginPage,
} from './consent-ui.js';
import {
  AUTHORIZE_MAX_SCOPE_LENGTH,
  AUTHORIZE_MAX_STATE_LENGTH,
  OAuthResourceError,
  buildAuthorizeErrorRedirect,
  issueAuthorizationCode,
  resolveResourcePluginSlug,
  type OAuthAuthorizeHandler,
  type ValidatedAuthorizeRequest,
} from './handshake.js';
import {
  DEFAULT_OPAQUE_TOKEN_BYTES,
  generateOpaqueToken,
  isValidCodeChallengeS256,
} from './pkce.js';
import {
  MCPHUB_CSRF_COOKIE_NAME,
  createSsoSession,
  extractCookieValue,
  formatClearCsrfCookie,
  formatCsrfCookie,
  resolveSsoSession,
  revokeSsoSession,
  verifyCsrfTokens,
} from './sso-session.js';

/** Maximum `application/x-www-form-urlencoded` body size accepted on consent/login POST routes (16 KB). */
export const CONSENT_FORM_MAX_BYTES = 16 * 1024;

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const RFC6749_SCOPE_TOKEN_RE = /^[\x21\x23-\x5B\x5D-\x7E]+$/;

/** Injectable upstream credential validation callback for `POST /oauth/authorize/login`. */
export type UpstreamLoginVerifier = (
  pluginSlug: string,
  credentialsInput: Readonly<Record<string, string>>,
  signal?: AbortSignal,
) => Promise<UpstreamValidationResult>;

/** Plugin-level authentication UI and validation descriptor injected into consent routes. */
export interface PluginAuthDescriptor {
  readonly loginPrompt?: PluginLoginPrompt;
  readonly validateUpstream?: (
    input: Readonly<Record<string, unknown>>,
    signal?: AbortSignal,
  ) => Promise<UpstreamValidationResult>;
}

/** Configuration options for {@link createSsoAuthorizeHandler}. */
export interface SsoAuthorizeHandlerOptions {
  readonly resolvePluginAuth?:
    ((pluginSlug: string) => PluginAuthDescriptor | undefined) | undefined;
  readonly generateToken?: (() => string) | undefined;
}

/** Configuration options for mounting `POST /oauth/authorize/{consent,login,switch}`. */
export interface SsoConsentRoutesOptions {
  readonly appBaseUrl?: string | undefined;
  readonly storage?: IStorageDriver | undefined;
  readonly cimdValidator?: ICimdValidator | undefined;
  readonly scopesSupported?: readonly string[] | undefined;
  readonly defaultPluginSlug?: string | undefined;
  readonly encryptionMasterKey?: string | undefined;
  readonly sessionTtlDays?: number | undefined;
  readonly loginVerifier?: UpstreamLoginVerifier | undefined;
  readonly resolvePluginAuth?:
    ((pluginSlug: string) => PluginAuthDescriptor | undefined) | undefined;
  readonly now?: (() => number) | undefined;
  readonly generateToken?: (() => string) | undefined;
  readonly generateAuthCode?: (() => string) | undefined;
  readonly authCodeTtlSeconds?: number | undefined;
}

type BoundedFormResult =
  | { readonly ok: true; readonly params: URLSearchParams }
  | { readonly ok: false; readonly status: 400 | 413; readonly message: string };

type PostPrecheckResult =
  | {
      readonly ok: true;
      readonly params: URLSearchParams;
      readonly authorizeRequest: ValidatedAuthorizeRequest;
    }
  | { readonly ok: false; readonly response: Response };

function portalJsonError(
  status: 400 | 403 | 413 | 500 | 503,
  error: string,
  errorDescription: string,
): Response {
  const headers = new Headers({
    'content-type': 'application/json; charset=utf-8',
  });
  applyPortalSecurityHeaders(headers);

  return new Response(
    JSON.stringify({
      error,
      error_description: errorDescription,
    }),
    { status, headers },
  );
}

function buildAuthorizeUrlWithParams(
  appBaseUrl: string,
  authorizeRequest: ValidatedAuthorizeRequest,
): string {
  const url = new URL(resolvePublicUrl(appBaseUrl, '/oauth/authorize'));
  url.searchParams.set('client_id', authorizeRequest.client.clientId);
  url.searchParams.set('redirect_uri', authorizeRequest.redirectUri);
  url.searchParams.set('response_type', 'code');
  url.searchParams.set('code_challenge', authorizeRequest.codeChallenge);
  url.searchParams.set('code_challenge_method', authorizeRequest.codeChallengeMethod);
  url.searchParams.set('resource', authorizeRequest.resourceUri);
  if (authorizeRequest.scope.length > 0) {
    url.searchParams.set('scope', authorizeRequest.scope);
  }
  if (authorizeRequest.state !== undefined) {
    url.searchParams.set('state', authorizeRequest.state);
  }
  return url.toString();
}

function createSeeOtherRedirect(location: string, setCookies: readonly string[] = []): Response {
  const headers = new Headers({ location });
  applyPortalSecurityHeaders(headers);
  for (const cookie of setCookies) {
    headers.append('set-cookie', cookie);
  }
  return new Response(null, { status: 303, headers });
}

async function cancelRequestBody(request: Request): Promise<void> {
  if (request.body !== null) {
    await request.body.cancel();
  }
}

async function readBoundedConsentForm(request: Request): Promise<BoundedFormResult> {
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
    if (/^\d+$/.test(trimmedLength) && Number(trimmedLength) > CONSENT_FORM_MAX_BYTES) {
      await cancelRequestBody(request);
      return {
        ok: false,
        status: 413,
        message: 'Form payload exceeds maximum allowed size',
      };
    }
  }

  if (request.body === null) {
    return {
      ok: false,
      status: 400,
      message: 'Form request body is empty',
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
        message: 'Failed to read form request payload',
      };
    }

    if (result.done) {
      break;
    }

    if (totalBytes + result.value.byteLength > CONSENT_FORM_MAX_BYTES) {
      await reader.cancel();
      return {
        ok: false,
        status: 413,
        message: 'Form payload exceeds maximum allowed size',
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

function buildSecuredErrorRedirect(
  redirectUri: string,
  error: Parameters<typeof buildAuthorizeErrorRedirect>[1],
  description: string,
  state?: string,
): Response {
  const res = buildAuthorizeErrorRedirect(redirectUri, error, description, state);
  applyPortalSecurityHeaders(res.headers);
  return res;
}

/**
 * Creates the interactive `OAuthAuthorizeHandler` for `GET /oauth/authorize`:
 * renders 1-click consent (`Case A`) when `mcphub_session` and a stored credential for
 * `pluginSlug` both exist, or upstream login (`Case B`) otherwise.
 */
export function createSsoAuthorizeHandler(
  options?: SsoAuthorizeHandlerOptions,
): OAuthAuthorizeHandler {
  const generateToken =
    options?.generateToken ?? (() => generateOpaqueToken(DEFAULT_OPAQUE_TOKEN_BYTES));

  return async ({ request, storage, authorizeRequest, now }) => {
    const resolvedSession = await resolveSsoSession(request, storage, now);
    const csrfToken = generateToken();
    const csrfCookie = formatCsrfCookie(csrfToken);

    if (resolvedSession !== null) {
      const credential = await storage.getUserCredential(
        resolvedSession.user.id,
        authorizeRequest.pluginSlug,
      );
      if (credential !== null) {
        const html = renderConsentPage({
          userEmail: resolvedSession.user.email,
          authorizeRequest,
          csrfToken,
        });
        return createPortalHtmlResponse(html, 200, [csrfCookie]);
      }
    }

    const pluginAuth = options?.resolvePluginAuth?.(authorizeRequest.pluginSlug);
    const html = renderLoginPage({
      authorizeRequest,
      csrfToken,
      loginPrompt: pluginAuth?.loginPrompt,
      userEmail: resolvedSession?.user.email,
    });
    return createPortalHtmlResponse(html, 200, [csrfCookie]);
  };
}

/**
 * Registers `POST /oauth/authorize/consent`, `POST /oauth/authorize/login`, and
 * `POST /oauth/authorize/switch` on the gateway Hono app.
 */
export function registerSsoConsentRoutes(app: Hono, options: SsoConsentRoutesOptions): void {
  const normalizedBaseUrl =
    options.appBaseUrl !== undefined ? parseAppBaseUrl(options.appBaseUrl) : undefined;
  if (options.defaultPluginSlug !== undefined) {
    assertValidPluginSlug(options.defaultPluginSlug);
  }

  const storage = options.storage;
  const cimdValidator =
    options.cimdValidator ??
    createCimdValidator({
      ...(storage !== undefined ? { storage } : {}),
    });
  const now = options.now ?? Date.now;
  const generateToken =
    options.generateToken ?? (() => generateOpaqueToken(DEFAULT_OPAQUE_TOKEN_BYTES));
  const scopesSupportedSet =
    options.scopesSupported !== undefined && options.scopesSupported.length > 0
      ? new Set(options.scopesSupported)
      : undefined;

  let cipherPromise: Promise<IAesGcmCipher> | undefined;
  function getCipher(masterKey: string): Promise<IAesGcmCipher> {
    cipherPromise ??= createAesGcmCipher({ masterKey });
    return cipherPromise;
  }

  async function validatePostPreconditions(request: Request): Promise<PostPrecheckResult> {
    if (normalizedBaseUrl === undefined) {
      return {
        ok: false,
        response: portalJsonError(503, 'server_misconfigured', 'APP_BASE_URL is not configured'),
      };
    }

    if (storage === undefined) {
      return {
        ok: false,
        response: portalJsonError(503, 'server_misconfigured', 'Storage driver is not configured'),
      };
    }

    const parsedForm = await readBoundedConsentForm(request);
    if (!parsedForm.ok) {
      return {
        ok: false,
        response: portalJsonError(parsedForm.status, 'invalid_request', parsedForm.message),
      };
    }

    const { params } = parsedForm;
    const cookieCsrf = extractCookieValue(request.headers.get('cookie'), MCPHUB_CSRF_COOKIE_NAME);
    const formCsrf = params.get('csrf_token');
    if (!verifyCsrfTokens(cookieCsrf, formCsrf)) {
      return {
        ok: false,
        response: portalJsonError(403, 'access_denied', 'Invalid or missing CSRF token'),
      };
    }

    const clientId = params.get('client_id');
    const redirectUri = params.get('redirect_uri');
    if (
      clientId === null ||
      clientId.length === 0 ||
      redirectUri === null ||
      redirectUri.length === 0
    ) {
      return {
        ok: false,
        response: portalJsonError(
          400,
          'invalid_request',
          'client_id and redirect_uri are required',
        ),
      };
    }

    let resolvedClient: ResolvedOAuthClient;
    try {
      resolvedClient = await resolveOAuthClient(clientId, redirectUri, {
        storage,
        cimdValidator,
      });
    } catch (error) {
      if (error instanceof ClientResolutionError && error.code !== 'server_error') {
        return {
          ok: false,
          response: portalJsonError(400, error.code, error.message),
        };
      }

      return {
        ok: false,
        response: portalJsonError(500, 'server_error', 'Failed to resolve OAuth client'),
      };
    }

    const rawState = params.get('state');
    let validatedState: string | undefined;
    if (rawState !== null) {
      if (
        rawState.length === 0 ||
        rawState.length > AUTHORIZE_MAX_STATE_LENGTH ||
        CONTROL_CHAR_RE.test(rawState)
      ) {
        return {
          ok: false,
          response: buildSecuredErrorRedirect(
            resolvedClient.redirectUri,
            'invalid_request',
            'Invalid state parameter',
          ),
        };
      }
      validatedState = rawState;
    }

    const responseType = params.get('response_type');
    if (responseType !== 'code') {
      return {
        ok: false,
        response: buildSecuredErrorRedirect(
          resolvedClient.redirectUri,
          responseType === null ? 'invalid_request' : 'unsupported_response_type',
          responseType === null
            ? 'response_type is required'
            : 'Only response_type=code is supported',
          validatedState,
        ),
      };
    }

    const codeChallengeMethod = params.get('code_challenge_method');
    if (codeChallengeMethod !== 'S256') {
      return {
        ok: false,
        response: buildSecuredErrorRedirect(
          resolvedClient.redirectUri,
          'invalid_request',
          'PKCE S256 is required',
          validatedState,
        ),
      };
    }

    const codeChallenge = params.get('code_challenge');
    if (codeChallenge === null || !isValidCodeChallengeS256(codeChallenge)) {
      return {
        ok: false,
        response: buildSecuredErrorRedirect(
          resolvedClient.redirectUri,
          'invalid_request',
          'Valid PKCE S256 code_challenge is required',
          validatedState,
        ),
      };
    }

    let resourceTarget: { pluginSlug: string; resourceUri: string };
    try {
      resourceTarget = resolveResourcePluginSlug(
        params.get('resource') ?? undefined,
        normalizedBaseUrl,
        options.defaultPluginSlug,
      );
    } catch (error) {
      const resourceError = error as OAuthResourceError;
      return {
        ok: false,
        response: buildSecuredErrorRedirect(
          resolvedClient.redirectUri,
          resourceError.code,
          resourceError.message,
          validatedState,
        ),
      };
    }

    const rawScope = params.get('scope');
    let scope = '';
    if (rawScope !== null && rawScope.length > 0) {
      if (rawScope.length > AUTHORIZE_MAX_SCOPE_LENGTH) {
        return {
          ok: false,
          response: buildSecuredErrorRedirect(
            resolvedClient.redirectUri,
            'invalid_scope',
            'Invalid scope parameter',
            validatedState,
          ),
        };
      }

      for (const token of rawScope.split(' ')) {
        if (
          !RFC6749_SCOPE_TOKEN_RE.test(token) ||
          (scopesSupportedSet !== undefined && !scopesSupportedSet.has(token))
        ) {
          return {
            ok: false,
            response: buildSecuredErrorRedirect(
              resolvedClient.redirectUri,
              'invalid_scope',
              'Invalid or unsupported scope',
              validatedState,
            ),
          };
        }
      }
      scope = rawScope;
    }

    return {
      ok: true,
      params,
      authorizeRequest: {
        client: resolvedClient,
        redirectUri: resolvedClient.redirectUri,
        pluginSlug: resourceTarget.pluginSlug,
        resourceUri: resourceTarget.resourceUri,
        codeChallenge,
        codeChallengeMethod: 'S256',
        scope,
        ...(validatedState !== undefined ? { state: validatedState } : {}),
      },
    };
  }

  app.post('/oauth/authorize/consent', async (c) => {
    const precheck = await validatePostPreconditions(c.req.raw);
    if (!precheck.ok) {
      return precheck.response;
    }

    const { params, authorizeRequest } = precheck;
    const resolvedSession = await resolveSsoSession(c.req.raw, storage!, now);
    if (resolvedSession === null) {
      return createSeeOtherRedirect(
        buildAuthorizeUrlWithParams(normalizedBaseUrl!, authorizeRequest),
      );
    }

    const decision = params.get('decision');
    if (decision === 'deny') {
      const res = buildSecuredErrorRedirect(
        authorizeRequest.redirectUri,
        'access_denied',
        'User denied access',
        authorizeRequest.state,
      );
      res.headers.append('set-cookie', formatClearCsrfCookie());
      return res;
    }

    if (decision !== 'allow') {
      return portalJsonError(400, 'invalid_request', 'Invalid consent decision');
    }

    const credential = await storage!.getUserCredential(
      resolvedSession.user.id,
      authorizeRequest.pluginSlug,
    );
    if (credential === null) {
      return createSeeOtherRedirect(
        buildAuthorizeUrlWithParams(normalizedBaseUrl!, authorizeRequest),
      );
    }

    const res = await issueAuthorizationCode({
      storage: storage!,
      userId: resolvedSession.user.id,
      authorizeRequest,
      now,
      ...(options.authCodeTtlSeconds !== undefined
        ? { ttlSeconds: options.authCodeTtlSeconds }
        : {}),
      ...(options.generateAuthCode !== undefined ? { generateCode: options.generateAuthCode } : {}),
    });
    applyPortalSecurityHeaders(res.headers);
    res.headers.append('set-cookie', formatClearCsrfCookie());
    return res;
  });

  app.post('/oauth/authorize/login', async (c) => {
    if (options.encryptionMasterKey === undefined) {
      return portalJsonError(
        503,
        'server_misconfigured',
        'ENCRYPTION_MASTER_KEY is not configured',
      );
    }

    const precheck = await validatePostPreconditions(c.req.raw);
    if (!precheck.ok) {
      return precheck.response;
    }

    const { params, authorizeRequest } = precheck;
    const pluginAuth = options.resolvePluginAuth?.(authorizeRequest.pluginSlug);
    const loginPrompt = pluginAuth?.loginPrompt ?? DEFAULT_LOGIN_PROMPT;
    const resolvedSession = await resolveSsoSession(c.req.raw, storage!, now);

    const credentialsInput: Record<string, string> = {};
    let hasMissingRequired = false;
    for (const field of loginPrompt.fields) {
      const rawValue = params.get(field.name) ?? '';
      const normalizedValue = field.type === 'password' ? rawValue : rawValue.trim();
      if (field.required && normalizedValue.length === 0) {
        hasMissingRequired = true;
      }
      credentialsInput[field.name] = normalizedValue;
    }

    if (hasMissingRequired) {
      const nextCsrf = generateToken();
      const html = renderLoginPage({
        authorizeRequest,
        csrfToken: nextCsrf,
        loginPrompt,
        errorMessage: 'Preencha todos os campos obrigatórios.',
        userEmail: resolvedSession?.user.email,
      });
      return createPortalHtmlResponse(html, 400, [formatCsrfCookie(nextCsrf)]);
    }

    const verifier: UpstreamLoginVerifier | undefined =
      options.loginVerifier ??
      (pluginAuth?.validateUpstream !== undefined
        ? (_slug, input, signal) => pluginAuth.validateUpstream!(input, signal)
        : undefined);

    if (verifier === undefined) {
      return portalJsonError(
        503,
        'server_misconfigured',
        'Upstream login verifier is not configured',
      );
    }

    const validation = await verifier(
      authorizeRequest.pluginSlug,
      credentialsInput,
      c.req.raw.signal,
    );

    if (!validation.valid) {
      const nextCsrf = generateToken();
      const safeError = sanitizeUpstreamText(validation.error);
      const html = renderLoginPage({
        authorizeRequest,
        csrfToken: nextCsrf,
        loginPrompt,
        errorMessage: safeError.length > 0 ? safeError : 'Credenciais inválidas.',
        userEmail: resolvedSession?.user.email,
      });
      return createPortalHtmlResponse(html, 401, [formatCsrfCookie(nextCsrf)]);
    }

    const nowIso = new Date(now()).toISOString();
    let userId: string;
    if (resolvedSession !== null) {
      userId = resolvedSession.user.id;
    } else {
      const resolvedEmail =
        validation.email ??
        credentialsInput.email ??
        `${validation.upstreamAccountId}@upstream.local`;
      const existingUser = await storage!.getUserByEmail(resolvedEmail);
      userId = existingUser?.id ?? crypto.randomUUID();
      await storage!.upsertUser({ id: userId, email: resolvedEmail, nowIso });
    }

    const cipher = await getCipher(options.encryptionMasterKey);
    const encryptedPayload = await cipher.encryptJson(validation.credentials, {
      aad: `${userId}:${authorizeRequest.pluginSlug}`,
    });

    await storage!.upsertUserCredential({
      userId,
      pluginSlug: authorizeRequest.pluginSlug,
      encryptedPayload,
      ...(validation.expiresAt !== undefined ? { expiresAt: validation.expiresAt } : {}),
      nowIso,
    });

    let sessionCookieHeader: string | undefined;
    if (resolvedSession === null) {
      const created = await createSsoSession({
        storage: storage!,
        userId,
        ...(options.sessionTtlDays !== undefined ? { sessionTtlDays: options.sessionTtlDays } : {}),
        now,
        generateToken,
      });
      sessionCookieHeader = created.setCookieHeader;
    }

    await storage!.touchUserActivity(userId, nowIso);

    const res = await issueAuthorizationCode({
      storage: storage!,
      userId,
      authorizeRequest,
      now,
      ...(options.authCodeTtlSeconds !== undefined
        ? { ttlSeconds: options.authCodeTtlSeconds }
        : {}),
      ...(options.generateAuthCode !== undefined ? { generateCode: options.generateAuthCode } : {}),
    });
    applyPortalSecurityHeaders(res.headers);
    res.headers.append('set-cookie', formatClearCsrfCookie());
    if (sessionCookieHeader !== undefined) {
      res.headers.append('set-cookie', sessionCookieHeader);
    }
    return res;
  });

  app.post('/oauth/authorize/switch', async (c) => {
    const precheck = await validatePostPreconditions(c.req.raw);
    if (!precheck.ok) {
      return precheck.response;
    }

    const clearSessionCookie = await revokeSsoSession(c.req.raw, storage!);
    const location = buildAuthorizeUrlWithParams(normalizedBaseUrl!, precheck.authorizeRequest);
    return createSeeOtherRedirect(location, [clearSessionCookie, formatClearCsrfCookie()]);
  });
}
