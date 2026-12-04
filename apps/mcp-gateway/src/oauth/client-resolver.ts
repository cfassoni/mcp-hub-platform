import type { IStorageDriver, OAuthClientKind } from '@mcphub/core';
import {
  CimdValidationError,
  isCimdClientId,
  type ICimdValidator,
  type ResolvedCimdClient,
} from './cimd.js';
import {
  assertAllowedStaticRedirectUri,
  isStaticClientId,
  type StaticOAuthClient,
} from './static-clients.js';

const MAX_CLIENT_ID_LENGTH = 2048;
const MAX_REDIRECT_URI_LENGTH = 2048;
// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const LOOPBACK_HOSTS = new Set<string>(['127.0.0.1', 'localhost', '[::1]']);

function parseUrlOrNull(value: string): URL | null {
  try {
    return new URL(value);
  } catch {
    return null;
  }
}

function isLoopbackEphemeralMatch(registeredUri: string, incomingUrl: URL): boolean {
  const registeredUrl = parseUrlOrNull(registeredUri);
  if (
    registeredUrl === null ||
    registeredUrl.protocol !== 'http:' ||
    registeredUrl.port !== '' ||
    !LOOPBACK_HOSTS.has(registeredUrl.hostname)
  ) {
    return false;
  }

  return (
    incomingUrl.hostname === registeredUrl.hostname &&
    incomingUrl.pathname === registeredUrl.pathname &&
    incomingUrl.search === registeredUrl.search
  );
}

/**
 * Matches an incoming `redirect_uri` against registered URIs by exact equality,
 * or per RFC 8252 Section 7.3 when a registered loopback `http:` URI omits a port.
 */
function matchesRegisteredRedirectUri(
  registeredUris: readonly string[],
  incomingRedirectUri: string,
): boolean {
  if (registeredUris.includes(incomingRedirectUri)) {
    return true;
  }

  const incomingUrl = parseUrlOrNull(incomingRedirectUri);
  if (
    incomingUrl === null ||
    incomingUrl.protocol !== 'http:' ||
    !LOOPBACK_HOSTS.has(incomingUrl.hostname) ||
    incomingUrl.port === '' ||
    incomingUrl.port === '0'
  ) {
    return false;
  }

  return registeredUris.some((registered) => isLoopbackEphemeralMatch(registered, incomingUrl));
}

/** Discriminated error codes emitted during Universal Client Triad resolution. */
export type ClientResolutionErrorCode = 'invalid_client' | 'invalid_redirect_uri' | 'server_error';

/**
 * Zero-leakage error boundary for OAuth 2.1 client and redirect URI resolution.
 * Never retains a `cause` property or internal diagnostics.
 */
export class ClientResolutionError extends Error {
  override readonly name = 'ClientResolutionError';
  readonly code: ClientResolutionErrorCode;

  constructor(code: ClientResolutionErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

/** Normalized OAuth 2.1 public client metadata paired with a verified `redirect_uri`. */
export interface ResolvedOAuthClient {
  readonly clientId: string;
  readonly kind: OAuthClientKind;
  readonly clientName?: string;
  readonly redirectUri: string;
  readonly scope?: string;
  readonly tokenEndpointAuthMethod: 'none';
}

/** Dependencies and per-request options for {@link resolveOAuthClient}. */
export interface ResolveOAuthClientOptions {
  readonly storage: IStorageDriver;
  readonly cimdValidator: ICimdValidator;
  readonly signal?: AbortSignal;
}

function assertPreLookupInputs(clientId: string, redirectUri: string): void {
  if (
    clientId.length === 0 ||
    clientId.length > MAX_CLIENT_ID_LENGTH ||
    /\s/.test(clientId) ||
    CONTROL_CHAR_RE.test(clientId)
  ) {
    throw new ClientResolutionError('invalid_client', 'client_id is invalid');
  }

  if (
    redirectUri.length === 0 ||
    redirectUri.length > MAX_REDIRECT_URI_LENGTH ||
    /\s/.test(redirectUri) ||
    CONTROL_CHAR_RE.test(redirectUri) ||
    redirectUri.includes('#')
  ) {
    throw new ClientResolutionError('invalid_redirect_uri', 'redirect_uri is invalid');
  }
}

/**
 * Deterministically resolves `(clientId, redirectUri)` across the Universal Client Triad
 * (`static` -> `cimd` -> `dcr`) with fail-closed isolation and exact callback verification.
 */
export async function resolveOAuthClient(
  clientId: string,
  redirectUri: string,
  options: ResolveOAuthClientOptions,
): Promise<ResolvedOAuthClient> {
  assertPreLookupInputs(clientId, redirectUri);

  if (isStaticClientId(clientId)) {
    let staticClient: StaticOAuthClient;
    try {
      staticClient = assertAllowedStaticRedirectUri(clientId, redirectUri);
    } catch {
      throw new ClientResolutionError(
        'invalid_redirect_uri',
        'redirect_uri is not allowed for this client',
      );
    }

    return {
      clientId: staticClient.clientId,
      kind: 'static',
      clientName: staticClient.clientName,
      redirectUri,
      tokenEndpointAuthMethod: 'none',
    };
  }

  if (isCimdClientId(clientId)) {
    let resolvedCimd: ResolvedCimdClient;
    try {
      resolvedCimd = await options.cimdValidator.resolveClient(
        clientId,
        options.signal !== undefined ? { signal: options.signal } : undefined,
      );
    } catch (error) {
      if (error instanceof CimdValidationError) {
        throw new ClientResolutionError('invalid_client', 'Client metadata validation failed');
      }
      throw new ClientResolutionError('server_error', 'Failed to resolve OAuth client');
    }

    if (!matchesRegisteredRedirectUri(resolvedCimd.redirectUris, redirectUri)) {
      throw new ClientResolutionError(
        'invalid_redirect_uri',
        'redirect_uri is not registered for this client',
      );
    }

    return {
      clientId: resolvedCimd.clientId,
      kind: 'cimd',
      ...(resolvedCimd.clientName !== undefined ? { clientName: resolvedCimd.clientName } : {}),
      redirectUri,
      ...(resolvedCimd.scope !== undefined ? { scope: resolvedCimd.scope } : {}),
      tokenEndpointAuthMethod: 'none',
    };
  }

  let stored;
  try {
    stored = await options.storage.getOAuthClient(clientId);
  } catch {
    throw new ClientResolutionError('server_error', 'Failed to resolve OAuth client');
  }

  if (
    stored === null ||
    stored.kind !== 'dcr' ||
    (stored.tokenEndpointAuthMethod !== undefined && stored.tokenEndpointAuthMethod !== 'none')
  ) {
    throw new ClientResolutionError('invalid_client', 'Unknown or invalid OAuth client');
  }

  if (!matchesRegisteredRedirectUri(stored.redirectUris, redirectUri)) {
    throw new ClientResolutionError(
      'invalid_redirect_uri',
      'redirect_uri is not registered for this client',
    );
  }

  return {
    clientId: stored.clientId,
    kind: 'dcr',
    ...(stored.clientName !== undefined ? { clientName: stored.clientName } : {}),
    redirectUri,
    ...(stored.scope !== undefined ? { scope: stored.scope } : {}),
    tokenEndpointAuthMethod: 'none',
  };
}
