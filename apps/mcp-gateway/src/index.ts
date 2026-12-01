import { createHealthPayload, type IStorageDriver } from '@mcphub/core';
import { Hono } from 'hono';
import type { GatewayConfig } from './config.js';
import { registerMcpChallengeMiddleware } from './oauth/challenge.js';
import { createCimdValidator, type CimdFetchFn, type ICimdValidator } from './oauth/cimd.js';
import { registerDcrRoutes, type DcrRoutesOptions } from './oauth/dcr.js';
import { registerDiscoveryRoutes } from './oauth/discovery.js';
import {
  registerOAuthHandshakeRoutes,
  type OAuthAuthorizeHandler,
  type OAuthHandshakeRoutesOptions,
} from './oauth/handshake.js';

/** Optional dependencies injected into the isomorphic Hono gateway application. */
export interface GatewayAppOptions {
  readonly config?: GatewayConfig;
  readonly storage?: IStorageDriver;
  readonly appBaseUrl?: string;
  readonly scopesSupported?: readonly string[];
  readonly cimdValidator?: ICimdValidator;
  readonly cimdFetch?: CimdFetchFn;
  readonly dcrOptions?: Omit<DcrRoutesOptions, 'storage'>;
  readonly defaultPluginSlug?: string;
  readonly authorizeHandler?: OAuthAuthorizeHandler;
  readonly handshakeOptions?: Omit<
    OAuthHandshakeRoutesOptions,
    | 'appBaseUrl'
    | 'storage'
    | 'cimdValidator'
    | 'scopesSupported'
    | 'defaultPluginSlug'
    | 'authorizeHandler'
  >;
}

/** Creates the isomorphic Hono gateway application. */
export function createApp(options?: GatewayAppOptions): Hono {
  const app = new Hono();
  const appBaseUrl = options?.appBaseUrl ?? options?.config?.appBaseUrl;
  const scopeOptions =
    options?.scopesSupported !== undefined ? { scopesSupported: options.scopesSupported } : {};

  const cimdValidator =
    options?.cimdValidator ??
    createCimdValidator({
      ...(options?.storage !== undefined ? { storage: options.storage } : {}),
      ...(options?.cimdFetch !== undefined ? { fetchFn: options.cimdFetch } : {}),
    });

  app.get('/health', (c) => c.json(createHealthPayload()));

  registerDiscoveryRoutes(app, {
    appBaseUrl,
    ...scopeOptions,
  });

  registerDcrRoutes(app, {
    storage: options?.storage,
    ...options?.dcrOptions,
  });

  registerOAuthHandshakeRoutes(app, {
    appBaseUrl,
    storage: options?.storage,
    cimdValidator,
    ...scopeOptions,
    defaultPluginSlug: options?.defaultPluginSlug,
    authorizeHandler: options?.authorizeHandler,
    ...options?.handshakeOptions,
  });

  registerMcpChallengeMiddleware(app, {
    appBaseUrl,
    ...scopeOptions,
  });

  return app;
}

export default createApp();

export {
  DEFAULT_HOST,
  DEFAULT_PORT,
  DEFAULT_USER_INACTIVITY_TTL_DAYS,
  MCPHUB_SESSION_COOKIE_NAME,
  formatSessionCookie,
  parseAppBaseUrl,
  parseGatewayConfig,
  resolvePublicUrl,
} from './config.js';
export type { GatewayConfig, GatewayEnvInput } from './config.js';

export {
  buildWwwAuthenticateHeader,
  createUnauthorizedResponse,
  extractBearerToken,
  registerMcpChallengeMiddleware,
} from './oauth/challenge.js';
export type {
  McpChallengeMiddlewareOptions,
  WwwAuthenticateChallengeOptions,
  WwwAuthenticateErrorCode,
} from './oauth/challenge.js';

export {
  buildAuthorizationServerMetadata,
  buildProtectedResourceMetadata,
  registerDiscoveryRoutes,
} from './oauth/discovery.js';
export type {
  AuthorizationServerMetadata,
  DiscoveryMetadataOptions,
  DiscoveryRoutesOptions,
  ProtectedResourceMetadata,
  ProtectedResourceMetadataOptions,
} from './oauth/discovery.js';

export {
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
} from './oauth/cimd.js';
export type {
  CimdErrorCode,
  CimdFetchFn,
  CimdValidatorOptions,
  ICimdValidator,
  ResolveCimdClientOptions,
  ResolvedCimdClient,
} from './oauth/cimd.js';

export { assertPublicHttpsUrl, isBlockedHostname, isPublicUnicastIp } from './oauth/ssrf.js';

export {
  DCR_MAX_CLIENT_NAME_LENGTH,
  DCR_MAX_PAYLOAD_BYTES,
  DCR_MAX_REDIRECT_URIS,
  DCR_MAX_SCOPE_LENGTH,
  DCR_MAX_URL_LENGTH,
  DcrValidationError,
  registerDcrRoutes,
  validateDcrRegistrationRequest,
} from './oauth/dcr.js';
export type { DcrErrorCode, DcrRoutesOptions, ValidatedDcrRegistration } from './oauth/dcr.js';

export {
  CHATGPT_ALLOWED_CALLBACK_ORIGINS,
  CHATGPT_ALLOWED_CALLBACK_PATH_PREFIX,
  CHATGPT_CLIENT_NAME,
  CHATGPT_STATIC_CLIENT_ID,
  STATIC_REDIRECT_URI_MAX_LENGTH,
  StaticClientValidationError,
  assertAllowedStaticRedirectUri,
  isAllowedStaticRedirectUri,
  isStaticClientId,
  resolveStaticClient,
} from './oauth/static-clients.js';
export type { StaticClientErrorCode, StaticOAuthClient } from './oauth/static-clients.js';

export {
  DEFAULT_OPAQUE_TOKEN_BYTES,
  PKCE_CODE_CHALLENGE_S256_LENGTH,
  PKCE_CODE_CHALLENGE_S256_REGEX,
  PKCE_CODE_VERIFIER_MAX_LENGTH,
  PKCE_CODE_VERIFIER_MIN_LENGTH,
  PKCE_CODE_VERIFIER_REGEX,
  computeCodeChallengeS256,
  generateOpaqueToken,
  hashOpaqueToken,
  isValidCodeChallengeS256,
  isValidCodeVerifier,
  verifyCodeChallengeS256,
} from './oauth/pkce.js';

export { ClientResolutionError, resolveOAuthClient } from './oauth/client-resolver.js';
export type {
  ClientResolutionErrorCode,
  ResolveOAuthClientOptions,
  ResolvedOAuthClient,
} from './oauth/client-resolver.js';

export {
  ACCESS_TOKEN_TTL_SECONDS,
  AUTH_CODE_TTL_SECONDS,
  AUTHORIZE_MAX_SCOPE_LENGTH,
  AUTHORIZE_MAX_STATE_LENGTH,
  OAuthResourceError,
  TOKEN_MAX_PAYLOAD_BYTES,
  buildAuthorizeErrorRedirect,
  issueAuthorizationCode,
  registerOAuthHandshakeRoutes,
  resolveResourcePluginSlug,
} from './oauth/handshake.js';
export type {
  IssueAuthorizationCodeInput,
  OAuthAuthorizeErrorCode,
  OAuthAuthorizeHandler,
  OAuthAuthorizeHandlerContext,
  OAuthHandshakeRoutesOptions,
  OAuthResourceErrorCode,
  OAuthTokenErrorCode,
  ResolvedResourceTarget,
  ValidatedAuthorizeRequest,
} from './oauth/handshake.js';
