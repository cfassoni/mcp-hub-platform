import {
  createAesGcmCipher,
  type IAesGcmCipher,
  type IStorageDriver,
  type MasterKeyInput,
  type PluginExecutionContext,
} from '@mcphub/core';
import { parseAppBaseUrl } from '../config.js';
import { createUnauthorizedResponse, extractBearerToken } from '../oauth/challenge.js';
import { hashOpaqueToken } from '../oauth/pkce.js';
import type { McpPluginDispatchContext } from './slug-router.js';

/** Machine-readable error codes surfaced by {@link McpAuthError}. */
export type McpAuthErrorCode = 'server_misconfigured' | 'invalid_token' | 'forbidden';

/** Configuration options for {@link createMcpExecutionContextResolver}. */
export interface McpAuthContextOptions {
  readonly appBaseUrl?: string | undefined;
  readonly storage?: IStorageDriver | undefined;
  readonly encryptionMasterKey?: MasterKeyInput | undefined;
  readonly scopesSupported?: readonly string[] | undefined;
  readonly now?: (() => number) | undefined;
}

/**
 * Zero-leakage HTTP auth error boundary thrown by `createMcpExecutionContextResolver`
 * and mapped directly to `err.response` by `createStreamableHttpHandler`.
 */
export class McpAuthError extends Error {
  override readonly name = 'McpAuthError';
  readonly code: McpAuthErrorCode;
  readonly status: 401 | 403 | 503;
  readonly response: Response;

  constructor(
    code: McpAuthErrorCode,
    status: 401 | 403 | 503,
    response: Response,
    message: string,
  ) {
    super(message);
    this.code = code;
    this.status = status;
    this.response = response;
  }
}

function isPlainObject(value: unknown): value is Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function createJsonErrorResponse(
  status: 403 | 503,
  error: McpAuthErrorCode,
  errorDescription: string,
): Response {
  return new Response(JSON.stringify({ error, error_description: errorDescription }), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function throwMisconfigured(description: string): never {
  throw new McpAuthError(
    'server_misconfigured',
    503,
    createJsonErrorResponse(503, 'server_misconfigured', description),
    description,
  );
}

function throwInvalidToken(
  appBaseUrl: string,
  scopesSupported: readonly string[] | undefined,
  description: string,
): never {
  const response = createUnauthorizedResponse(appBaseUrl, {
    ...(scopesSupported !== undefined ? { scopes: scopesSupported } : {}),
    error: 'invalid_token',
    errorDescription: description,
  });
  throw new McpAuthError('invalid_token', 401, response, description);
}

function throwForbidden(description: string): never {
  throw new McpAuthError(
    'forbidden',
    403,
    createJsonErrorResponse(403, 'forbidden', description),
    description,
  );
}

/**
 * Creates a fail-closed `ResolveExecutionContextFn` that validates OAuth 2.1 Bearer tokens,
 * enforces cross-plugin tenant isolation, slides `users.last_activity_at`, decrypts
 * `AES-256-GCM` upstream credentials, and injects a scoped `PluginExecutionContext`.
 */
export function createMcpExecutionContextResolver(
  options: McpAuthContextOptions,
): (ctx: McpPluginDispatchContext) => Promise<PluginExecutionContext> {
  const nowFn = options.now ?? (() => Date.now());

  return async ({ request, plugin, slug }) => {
    let normalizedBaseUrl: string;
    try {
      normalizedBaseUrl = parseAppBaseUrl(options.appBaseUrl);
    } catch {
      throwMisconfigured('APP_BASE_URL is not configured');
    }

    const { storage, encryptionMasterKey } = options;
    if (storage === undefined || encryptionMasterKey === undefined) {
      throwMisconfigured('Auth storage or encryption key is not configured');
    }

    let cipher: IAesGcmCipher;
    try {
      cipher = await createAesGcmCipher({ masterKey: encryptionMasterKey });
    } catch {
      throwMisconfigured('Auth storage or encryption key is not configured');
    }

    const rawToken = extractBearerToken(request.headers.get('authorization') ?? undefined);
    if (rawToken === null) {
      throwInvalidToken(
        normalizedBaseUrl,
        options.scopesSupported,
        'Missing or malformed Bearer token',
      );
    }

    const nowIso = new Date(nowFn()).toISOString();
    const tokenHash = await hashOpaqueToken(rawToken);
    const tokenRecord = await storage.getActiveTokenByHash(tokenHash, nowIso);
    if (tokenRecord === null) {
      throwInvalidToken(
        normalizedBaseUrl,
        options.scopesSupported,
        'Access token is invalid, expired, or revoked',
      );
    }

    if (tokenRecord.pluginSlug !== slug) {
      throwForbidden('Token is not authorized for this plugin');
    }

    const user = await storage.getUserById(tokenRecord.userId);
    if (user === null) {
      throwInvalidToken(
        normalizedBaseUrl,
        options.scopesSupported,
        'User account is no longer active',
      );
    }

    await storage.touchUserActivity(tokenRecord.userId, nowIso);

    const authRequirements = plugin.getAuthRequirements();
    const credentialRecord = await storage.getUserCredential(tokenRecord.userId, slug);
    const aad = `${tokenRecord.userId}:${slug}`;

    let credentials: Readonly<Record<string, unknown>> | null;
    if (credentialRecord === null) {
      if (authRequirements.authType !== 'none') {
        throwInvalidToken(
          normalizedBaseUrl,
          options.scopesSupported,
          'Upstream credentials are not configured',
        );
      }
      credentials = null;
    } else {
      let decrypted: unknown;
      try {
        decrypted = await cipher.decryptJson(credentialRecord.encryptedPayload, { aad });
      } catch {
        throwInvalidToken(
          normalizedBaseUrl,
          options.scopesSupported,
          'Stored upstream credentials could not be decrypted',
        );
      }
      if (!isPlainObject(decrypted)) {
        throwInvalidToken(
          normalizedBaseUrl,
          options.scopesSupported,
          'Stored upstream credentials could not be decrypted',
        );
      }
      credentials = decrypted;
    }

    const updateCredentials = async (next: Readonly<Record<string, unknown>>): Promise<void> => {
      if (!isPlainObject(next)) {
        throw new RangeError('Updated credentials must be a plain object');
      }
      const encryptedPayload = await cipher.encryptJson(next, { aad });
      await storage.upsertUserCredential({
        userId: tokenRecord.userId,
        pluginSlug: slug,
        encryptedPayload,
        nowIso: new Date(nowFn()).toISOString(),
      });
    };

    return {
      userId: tokenRecord.userId,
      pluginSlug: slug,
      credentials,
      updateCredentials,
      signal: request.signal,
    };
  };
}
