export const CHATGPT_STATIC_CLIENT_ID = 'chatgpt' as const;
export const CHATGPT_CLIENT_NAME = 'ChatGPT' as const;
export const CHATGPT_ALLOWED_CALLBACK_ORIGINS = [
  'https://chat.openai.com',
  'https://chatgpt.com',
] as const;
export const CHATGPT_ALLOWED_CALLBACK_PATH_PREFIX = '/aip/' as const;
export const STATIC_REDIRECT_URI_MAX_LENGTH = 2048;

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const ENCODED_SLASH_RE = /%2f|%5c/i;
const CHATGPT_ALLOWED_ORIGINS_SET = new Set<string>(CHATGPT_ALLOWED_CALLBACK_ORIGINS);

/** Discriminated error codes emitted by static OAuth client and callback validation. */
export type StaticClientErrorCode = 'invalid_client' | 'invalid_redirect_uri';

/** Validation error thrown when resolving or validating a static pre-configured OAuth client. */
export class StaticClientValidationError extends Error {
  override readonly name = 'StaticClientValidationError';
  readonly code: StaticClientErrorCode;

  constructor(code: StaticClientErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

/** Static pre-configured OAuth 2.1 public client descriptor (e.g., ChatGPT Actions / Custom GPTs). */
export interface StaticOAuthClient {
  readonly clientId: typeof CHATGPT_STATIC_CLIENT_ID;
  readonly kind: 'static';
  readonly clientName: typeof CHATGPT_CLIENT_NAME;
  readonly allowedOrigins: readonly string[];
  readonly allowedPathPrefix: typeof CHATGPT_ALLOWED_CALLBACK_PATH_PREFIX;
  readonly tokenEndpointAuthMethod: 'none';
}

const CHATGPT_STATIC_CLIENT: StaticOAuthClient = Object.freeze({
  clientId: CHATGPT_STATIC_CLIENT_ID,
  kind: 'static',
  clientName: CHATGPT_CLIENT_NAME,
  allowedOrigins: Object.freeze([...CHATGPT_ALLOWED_CALLBACK_ORIGINS]),
  allowedPathPrefix: CHATGPT_ALLOWED_CALLBACK_PATH_PREFIX,
  tokenEndpointAuthMethod: 'none',
});

function invalidRedirectUriError(): StaticClientValidationError {
  return new StaticClientValidationError(
    'invalid_redirect_uri',
    'redirect_uri is not an allowed official OpenAI callback URL',
  );
}

/**
 * Resolves a pre-configured static OAuth client by exact `client_id`,
 * returning `null` when `clientId` does not match a known static client.
 */
export function resolveStaticClient(clientId: string): StaticOAuthClient | null {
  if (clientId !== CHATGPT_STATIC_CLIENT_ID) {
    return null;
  }

  return CHATGPT_STATIC_CLIENT;
}

/** Returns `true` when `clientId` matches a known static pre-configured OAuth client. */
export function isStaticClientId(clientId: string): boolean {
  return resolveStaticClient(clientId) !== null;
}

/**
 * Validates that `clientId` is a known static client and that `redirectUri`
 * strictly targets an official OpenAI callback origin (`https://chat.openai.com/aip/...`
 * or `https://chatgpt.com/aip/...`) without parser differentials or path traversal.
 */
export function assertAllowedStaticRedirectUri(
  clientId: string,
  redirectUri: string,
): StaticOAuthClient {
  const client = resolveStaticClient(clientId);
  if (client === null) {
    throw new StaticClientValidationError('invalid_client', 'Unknown static OAuth client_id');
  }

  if (
    redirectUri.length === 0 ||
    redirectUri.length > STATIC_REDIRECT_URI_MAX_LENGTH ||
    /\s/.test(redirectUri) ||
    CONTROL_CHAR_RE.test(redirectUri) ||
    redirectUri.includes('\\') ||
    redirectUri.includes('#')
  ) {
    throw invalidRedirectUriError();
  }

  let parsed: URL;
  try {
    parsed = new URL(redirectUri);
  } catch {
    throw invalidRedirectUriError();
  }

  if (
    !CHATGPT_ALLOWED_ORIGINS_SET.has(parsed.origin) ||
    !redirectUri.startsWith(`${parsed.origin}${client.allowedPathPrefix}`) ||
    !parsed.pathname.startsWith(client.allowedPathPrefix) ||
    parsed.pathname.length <= client.allowedPathPrefix.length
  ) {
    throw invalidRedirectUriError();
  }

  const rawPathname = redirectUri.slice(parsed.origin.length).split('?', 1)[0]!;
  if (ENCODED_SLASH_RE.test(rawPathname)) {
    throw invalidRedirectUriError();
  }

  const suffix = rawPathname.slice(client.allowedPathPrefix.length);
  if (suffix.startsWith('/')) {
    throw invalidRedirectUriError();
  }

  for (const segment of rawPathname.split('/')) {
    const normalizedSegment = segment.replace(/%2e/gi, '.');
    if (normalizedSegment === '.' || normalizedSegment === '..') {
      throw invalidRedirectUriError();
    }
  }

  return client;
}

/** Returns `true` when `redirectUri` is valid for the static `clientId`, otherwise `false`. */
export function isAllowedStaticRedirectUri(clientId: string, redirectUri: string): boolean {
  try {
    assertAllowedStaticRedirectUri(clientId, redirectUri);
    return true;
  } catch {
    return false;
  }
}
