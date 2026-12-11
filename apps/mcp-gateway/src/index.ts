import { createHealthPayload, type IMcpPlugin, type IStorageDriver } from '@mcphub/core';
import { registerHubWebRoutes } from '@mcphub/hub-web';
import { Hono } from 'hono';
import type { GatewayConfig } from './config.js';
import { createMcpExecutionContextResolver } from './mcp/auth-context.js';
import {
  createPluginRegistry,
  isPluginRegistry,
  registerMcpSlugRouter,
  type McpPluginDispatchHandler,
  type PluginRegistry,
} from './mcp/slug-router.js';
import {
  createStreamableHttpHandler,
  type ResolveExecutionContextFn,
  type StreamableHttpOptions,
} from './mcp/streamable-http.js';
import { registerMcpChallengeMiddleware } from './oauth/challenge.js';
import { createCimdValidator, type CimdFetchFn, type ICimdValidator } from './oauth/cimd.js';
import {
  createSsoAuthorizeHandler,
  registerSsoConsentRoutes,
  type PluginAuthDescriptor,
  type SsoConsentRoutesOptions,
  type UpstreamLoginVerifier,
} from './oauth/consent-routes.js';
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
  readonly encryptionMasterKey?: string;
  readonly sessionTtlDays?: number;
  readonly loginVerifier?: UpstreamLoginVerifier;
  readonly resolvePluginAuth?: (pluginSlug: string) => PluginAuthDescriptor | undefined;
  readonly plugins?: readonly IMcpPlugin[] | PluginRegistry;
  readonly mcpDispatch?: McpPluginDispatchHandler;
  readonly streamableHttp?: boolean | StreamableHttpOptions;
  readonly resolveExecutionContext?: ResolveExecutionContextFn;
  readonly ssoOptions?: Omit<
    SsoConsentRoutesOptions,
    | 'appBaseUrl'
    | 'storage'
    | 'cimdValidator'
    | 'scopesSupported'
    | 'defaultPluginSlug'
    | 'encryptionMasterKey'
    | 'sessionTtlDays'
    | 'loginVerifier'
    | 'resolvePluginAuth'
  >;
}

/** Creates the isomorphic Hono gateway application. */
export function createApp(options?: GatewayAppOptions): Hono {
  const app = new Hono();
  const appBaseUrl = options?.appBaseUrl ?? options?.config?.appBaseUrl;
  const encryptionMasterKey = options?.encryptionMasterKey ?? options?.config?.encryptionMasterKey;
  const scopeOptions =
    options?.scopesSupported !== undefined ? { scopesSupported: options.scopesSupported } : {};

  const cimdValidator =
    options?.cimdValidator ??
    createCimdValidator({
      ...(options?.storage !== undefined ? { storage: options.storage } : {}),
      ...(options?.cimdFetch !== undefined ? { fetchFn: options.cimdFetch } : {}),
    });

  const registry =
    options?.plugins !== undefined
      ? isPluginRegistry(options.plugins)
        ? options.plugins
        : createPluginRegistry(options.plugins)
      : createPluginRegistry();

  const resolvePluginAuth =
    options?.resolvePluginAuth ??
    ((pluginSlug: string) => {
      const plugin = registry.get(pluginSlug);
      if (plugin === undefined) {
        return undefined;
      }
      const auth = plugin.getAuthRequirements();
      return {
        ...(auth.loginPrompt !== undefined ? { loginPrompt: auth.loginPrompt } : {}),
        ...(auth.validateUpstream !== undefined ? { validateUpstream: auth.validateUpstream } : {}),
      };
    });

  const ssoEnabled =
    options?.authorizeHandler === undefined &&
    encryptionMasterKey !== undefined &&
    options?.storage !== undefined &&
    appBaseUrl !== undefined;

  const authorizeHandler =
    options?.authorizeHandler ??
    (ssoEnabled
      ? createSsoAuthorizeHandler({
          resolvePluginAuth,
          generateToken: options?.ssoOptions?.generateToken,
        })
      : undefined);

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
    authorizeHandler,
    ...options?.handshakeOptions,
  });

  if (ssoEnabled) {
    registerSsoConsentRoutes(app, {
      appBaseUrl,
      storage: options.storage,
      cimdValidator,
      ...scopeOptions,
      defaultPluginSlug: options?.defaultPluginSlug,
      encryptionMasterKey,
      sessionTtlDays: options?.sessionTtlDays,
      loginVerifier: options?.loginVerifier,
      resolvePluginAuth,
      ...options?.ssoOptions,
    });
  }

  registerMcpChallengeMiddleware(app, {
    appBaseUrl,
    ...scopeOptions,
  });

  registerHubWebRoutes(app, {
    plugins: registry.list(),
    appBaseUrl,
  });

  const streamableHttpEnabled =
    (options?.streamableHttp !== undefined && options.streamableHttp !== false) ||
    options?.resolveExecutionContext !== undefined;

  const resolvedExecutionContext =
    options?.resolveExecutionContext ??
    (streamableHttpEnabled &&
    options?.storage !== undefined &&
    encryptionMasterKey !== undefined &&
    appBaseUrl !== undefined
      ? createMcpExecutionContextResolver({
          appBaseUrl,
          storage: options.storage,
          encryptionMasterKey,
          ...scopeOptions,
        })
      : undefined);

  const dispatch =
    options?.mcpDispatch ??
    (streamableHttpEnabled
      ? createStreamableHttpHandler({
          ...(typeof options?.streamableHttp === 'object' ? options.streamableHttp : {}),
          ...(resolvedExecutionContext !== undefined
            ? { resolveExecutionContext: resolvedExecutionContext }
            : {}),
        })
      : undefined);

  registerMcpSlugRouter(app, {
    registry,
    dispatch,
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

export {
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
} from './oauth/sso-session.js';
export type {
  CreateSsoSessionInput,
  CreatedSsoSession,
  ResolvedSsoSession,
} from './oauth/sso-session.js';

export {
  DEFAULT_LOGIN_PROMPT,
  PORTAL_SECURITY_HEADERS,
  applyPortalSecurityHeaders,
  createPortalHtmlResponse,
  escapeHtml,
  renderConsentPage,
  renderLoginPage,
} from './oauth/consent-ui.js';
export type { ConsentPageInput, LoginPageInput } from './oauth/consent-ui.js';

export {
  CONSENT_FORM_MAX_BYTES,
  createSsoAuthorizeHandler,
  registerSsoConsentRoutes,
} from './oauth/consent-routes.js';
export type {
  PluginAuthDescriptor,
  SsoAuthorizeHandlerOptions,
  SsoConsentRoutesOptions,
  UpstreamLoginVerifier,
} from './oauth/consent-routes.js';

export {
  createPluginRegistry,
  isPluginRegistry,
  registerMcpSlugRouter,
} from './mcp/slug-router.js';
export type {
  McpPluginDispatchContext,
  McpPluginDispatchHandler,
  McpSlugRouterOptions,
  PluginRegistry,
} from './mcp/slug-router.js';

export {
  DEFAULT_MCP_MAX_SESSIONS,
  DEFAULT_MCP_PROTOCOL_VERSION,
  DEFAULT_MCP_SESSION_TTL_MS,
  DEFAULT_SKILLS_CACHE_TTL_MS,
  DEFAULT_SKILLS_PAGE_SIZE,
  DEFAULT_SSE_KEEPALIVE_MS,
  MCP_MAX_BODY_BYTES,
  MCP_PROTOCOL_VERSION_HEADER,
  MCP_SESSION_ID_HEADER,
  SUPPORTED_MCP_PROTOCOL_VERSIONS,
  createMcpSessionStore,
  createStreamableHttpHandler,
} from './mcp/streamable-http.js';
export type {
  GetSkillResult,
  ListSkillsResult,
  McpProtocolVersion,
  McpServerIcon,
  McpServerMetadataOverride,
  McpSessionRecord,
  McpSessionStore,
  McpSessionStoreOptions,
  McpToolCallLogEvent,
  McpToolCallLogger,
  ResolveExecutionContextFn,
  StreamableHttpOptions,
} from './mcp/streamable-http.js';

export { McpAuthError, createMcpExecutionContextResolver } from './mcp/auth-context.js';
export type { McpAuthContextOptions, McpAuthErrorCode } from './mcp/auth-context.js';
