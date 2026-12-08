import type { IStorageDriver } from '@mcphub/core';
import type { Hono } from 'hono';

export const DCR_MAX_PAYLOAD_BYTES = 16 * 1024;
export const DCR_MAX_REDIRECT_URIS = 32;
export const DCR_MAX_URL_LENGTH = 2048;
export const DCR_MAX_CLIENT_NAME_LENGTH = 256;
export const DCR_MAX_SCOPE_LENGTH = 1024;

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const RFC6749_SCOPE_TOKEN_RE = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);
const ALLOWED_GRANT_TYPES = new Set(['authorization_code', 'refresh_token']);

/** RFC 7591 §3.2.2 error codes returned by `POST /oauth/register`. */
export type DcrErrorCode = 'invalid_redirect_uri' | 'invalid_client_metadata';

/** Validation error thrown during RFC 7591 Dynamic Client Registration. */
export class DcrValidationError extends Error {
  override readonly name = 'DcrValidationError';
  readonly code: DcrErrorCode;
  readonly status: 400 | 413;

  constructor(code: DcrErrorCode, message: string, status: 400 | 413 = 400) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

/** Validated and normalized public PKCE client registration metadata. */
export interface ValidatedDcrRegistration {
  readonly redirectUris: readonly string[];
  readonly clientName?: string;
  readonly grantTypes:
    readonly ['authorization_code'] | readonly ['authorization_code', 'refresh_token'];
  readonly responseTypes: readonly ['code'];
  readonly tokenEndpointAuthMethod: 'none';
  readonly scope?: string;
}

/** Options for registering RFC 7591 `POST /oauth/register` on a Hono gateway app. */
export interface DcrRoutesOptions {
  readonly storage?: IStorageDriver | undefined;
  readonly now?: () => number;
  readonly generateClientId?: () => string;
}

function defaultGenerateClientId(): string {
  return `dcr_${crypto.randomUUID()}`;
}

function validateRedirectUri(rawUri: unknown): string {
  if (
    typeof rawUri !== 'string' ||
    rawUri.length === 0 ||
    rawUri.length > DCR_MAX_URL_LENGTH ||
    /\s/.test(rawUri) ||
    CONTROL_CHAR_RE.test(rawUri) ||
    rawUri.includes('#')
  ) {
    throw new DcrValidationError('invalid_redirect_uri', 'redirect_uris contains an invalid URI');
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUri);
  } catch {
    throw new DcrValidationError('invalid_redirect_uri', 'redirect_uris contains an invalid URI');
  }

  if (parsed.username !== '' || parsed.password !== '' || parsed.hash !== '') {
    throw new DcrValidationError(
      'invalid_redirect_uri',
      'redirect_uris must not contain credentials or fragments',
    );
  }

  if (parsed.protocol === 'https:') {
    return rawUri;
  }

  if (parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname)) {
    return rawUri;
  }

  throw new DcrValidationError(
    'invalid_redirect_uri',
    'redirect_uris must use HTTPS or RFC 8252 loopback HTTP',
  );
}

function validateGrantTypes(
  value: unknown,
): readonly ['authorization_code'] | readonly ['authorization_code', 'refresh_token'] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new DcrValidationError(
      'invalid_client_metadata',
      'grant_types must be a non-empty string array',
    );
  }

  let hasAuthorizationCode = false;
  let hasRefreshToken = false;
  for (const entry of value) {
    if (typeof entry !== 'string' || !ALLOWED_GRANT_TYPES.has(entry)) {
      throw new DcrValidationError(
        'invalid_client_metadata',
        'grant_types contains an unsupported grant type',
      );
    }
    if (entry === 'authorization_code') {
      hasAuthorizationCode = true;
    } else {
      hasRefreshToken = true;
    }
  }

  if (!hasAuthorizationCode) {
    throw new DcrValidationError(
      'invalid_client_metadata',
      'grant_types must include authorization_code',
    );
  }

  return hasRefreshToken ? ['authorization_code', 'refresh_token'] : ['authorization_code'];
}

function validateResponseTypes(value: unknown): readonly ['code'] {
  if (!Array.isArray(value) || value.length === 0) {
    throw new DcrValidationError(
      'invalid_client_metadata',
      'response_types must be a non-empty string array',
    );
  }

  for (const entry of value) {
    if (typeof entry !== 'string' || entry !== 'code') {
      throw new DcrValidationError('invalid_client_metadata', 'response_types only supports code');
    }
  }

  return ['code'];
}

/**
 * Validates an RFC 7591 Dynamic Client Registration JSON payload for public PKCE S256 clients.
 */
export function validateDcrRegistrationRequest(rawPayload: unknown): ValidatedDcrRegistration {
  if (typeof rawPayload !== 'object' || rawPayload === null || Array.isArray(rawPayload)) {
    throw new DcrValidationError(
      'invalid_client_metadata',
      'Registration payload must be a JSON object',
    );
  }

  const record = rawPayload as Record<string, unknown>;

  if (
    ('client_id' in record && record.client_id !== undefined) ||
    ('client_secret' in record && record.client_secret !== undefined)
  ) {
    throw new DcrValidationError(
      'invalid_client_metadata',
      'Registration payload must not supply client_id or client_secret',
    );
  }

  if (
    !Array.isArray(record.redirect_uris) ||
    record.redirect_uris.length === 0 ||
    record.redirect_uris.length > DCR_MAX_REDIRECT_URIS
  ) {
    throw new DcrValidationError(
      'invalid_redirect_uri',
      'redirect_uris must contain between 1 and 32 entries',
    );
  }

  const deduplicatedUris = new Set<string>();
  for (const entry of record.redirect_uris) {
    deduplicatedUris.add(validateRedirectUri(entry));
  }
  const redirectUris = [...deduplicatedUris];

  let clientName: string | undefined;
  if (record.client_name !== undefined) {
    if (typeof record.client_name !== 'string' || CONTROL_CHAR_RE.test(record.client_name)) {
      throw new DcrValidationError('invalid_client_metadata', 'client_name is invalid');
    }
    const trimmed = record.client_name.trim();
    if (trimmed.length === 0 || trimmed.length > DCR_MAX_CLIENT_NAME_LENGTH) {
      throw new DcrValidationError('invalid_client_metadata', 'client_name length is invalid');
    }
    clientName = trimmed;
  }

  const grantTypes =
    record.grant_types !== undefined
      ? validateGrantTypes(record.grant_types)
      : (['authorization_code'] as const);

  const responseTypes =
    record.response_types !== undefined
      ? validateResponseTypes(record.response_types)
      : (['code'] as const);

  if (
    record.token_endpoint_auth_method !== undefined &&
    record.token_endpoint_auth_method !== 'none'
  ) {
    throw new DcrValidationError(
      'invalid_client_metadata',
      'token_endpoint_auth_method must be none',
    );
  }

  let scope: string | undefined;
  if (record.scope !== undefined) {
    if (
      typeof record.scope !== 'string' ||
      record.scope.length === 0 ||
      record.scope.length > DCR_MAX_SCOPE_LENGTH
    ) {
      throw new DcrValidationError(
        'invalid_client_metadata',
        'scope must be a non-empty string within length limit',
      );
    }
    for (const token of record.scope.split(' ')) {
      if (!RFC6749_SCOPE_TOKEN_RE.test(token)) {
        throw new DcrValidationError('invalid_client_metadata', 'scope contains invalid tokens');
      }
    }
    scope = record.scope;
  }

  return {
    redirectUris,
    ...(clientName !== undefined ? { clientName } : {}),
    grantTypes,
    responseTypes,
    tokenEndpointAuthMethod: 'none',
    ...(scope !== undefined ? { scope } : {}),
  };
}

async function readBoundedRegistrationJson(request: Request): Promise<unknown> {
  const rawContentType = request.headers.get('content-type');
  const mediaType = rawContentType?.split(';', 1)[0]?.trim().toLowerCase();
  if (mediaType !== 'application/json') {
    if (request.body !== null) {
      await request.body.cancel();
    }
    throw new DcrValidationError(
      'invalid_client_metadata',
      'Content-Type must be application/json',
    );
  }

  const rawContentLength = request.headers.get('content-length');
  if (rawContentLength !== null) {
    const trimmedLength = rawContentLength.trim();
    if (/^\d+$/.test(trimmedLength) && Number(trimmedLength) > DCR_MAX_PAYLOAD_BYTES) {
      if (request.body !== null) {
        await request.body.cancel();
      }
      throw new DcrValidationError(
        'invalid_client_metadata',
        'Registration payload exceeds maximum allowed size',
        413,
      );
    }
  }

  if (request.body === null) {
    throw new DcrValidationError('invalid_client_metadata', 'Registration body is empty');
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  while (true) {
    let result: ReadableStreamReadResult<Uint8Array>;
    try {
      result = await reader.read();
    } catch {
      throw new DcrValidationError(
        'invalid_client_metadata',
        'Failed to read registration payload',
      );
    }
    if (result.done) {
      break;
    }
    if (totalBytes + result.value.byteLength > DCR_MAX_PAYLOAD_BYTES) {
      await reader.cancel();
      throw new DcrValidationError(
        'invalid_client_metadata',
        'Registration payload exceeds maximum allowed size',
        413,
      );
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

  try {
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    return JSON.parse(decoded);
  } catch {
    throw new DcrValidationError('invalid_client_metadata', 'Request body is not valid UTF-8 JSON');
  }
}

function summarizeDcrPayloadForLog(rawPayload: unknown): Record<string, unknown> | undefined {
  if (typeof rawPayload !== 'object' || rawPayload === null || Array.isArray(rawPayload)) {
    return undefined;
  }

  const record = rawPayload as Record<string, unknown>;
  const redirectOrigins = Array.isArray(record.redirect_uris)
    ? record.redirect_uris.map((entry) => {
        if (typeof entry !== 'string') {
          return 'non-string';
        }
        try {
          const parsed = new URL(entry);
          return `${parsed.protocol}//${parsed.host}`;
        } catch {
          return 'invalid-url';
        }
      })
    : undefined;

  return {
    keys: Object.keys(record).sort(),
    ...(typeof record.token_endpoint_auth_method === 'string'
      ? { token_endpoint_auth_method: record.token_endpoint_auth_method }
      : {}),
    ...(Array.isArray(record.grant_types) ? { grant_types: record.grant_types } : {}),
    ...(Array.isArray(record.response_types) ? { response_types: record.response_types } : {}),
    ...(redirectOrigins !== undefined ? { redirect_origins: redirectOrigins } : {}),
    has_client_id: 'client_id' in record && record.client_id !== undefined,
    has_client_secret: 'client_secret' in record && record.client_secret !== undefined,
  };
}

/**
 * Registers the RFC 7591 `POST /oauth/register` Dynamic Client Registration endpoint on a Hono app,
 * failing closed with `503` when `storage` is unconfigured.
 */
export function registerDcrRoutes(app: Hono, options: DcrRoutesOptions): void {
  const storage = options.storage;
  const now = options.now ?? Date.now;
  const generateClientId = options.generateClientId ?? defaultGenerateClientId;

  app.post('/oauth/register', async (c) => {
    c.header('cache-control', 'no-store');

    if (storage === undefined) {
      return c.json(
        {
          error: 'server_misconfigured',
          error_description: 'Storage driver is not configured',
        },
        503,
      );
    }

    let rawBody: unknown;
    try {
      rawBody = await readBoundedRegistrationJson(c.req.raw);
      const validated = validateDcrRegistrationRequest(rawBody);

      const nowMs = now();
      const nowIso = new Date(nowMs).toISOString();
      const clientId = generateClientId();

      const existing = await storage.getOAuthClient(clientId);
      if (existing !== null) {
        return c.json(
          {
            error: 'server_error',
            error_description: 'Failed to persist client registration',
          },
          500,
        );
      }

      await storage.upsertOAuthClient({
        clientId,
        kind: 'dcr',
        ...(validated.clientName !== undefined ? { clientName: validated.clientName } : {}),
        redirectUris: [...validated.redirectUris],
        ...(validated.scope !== undefined ? { scope: validated.scope } : {}),
        tokenEndpointAuthMethod: validated.tokenEndpointAuthMethod,
        nowIso,
      });

      return c.json(
        {
          client_id: clientId,
          client_id_issued_at: Math.floor(nowMs / 1000),
          redirect_uris: [...validated.redirectUris],
          grant_types: [...validated.grantTypes],
          response_types: [...validated.responseTypes],
          token_endpoint_auth_method: validated.tokenEndpointAuthMethod,
          ...(validated.clientName !== undefined ? { client_name: validated.clientName } : {}),
          ...(validated.scope !== undefined ? { scope: validated.scope } : {}),
        },
        201,
      );
    } catch (error) {
      if (error instanceof DcrValidationError) {
        const metadataSummary = summarizeDcrPayloadForLog(rawBody);
        console.warn(
          JSON.stringify({
            ts: new Date().toISOString(),
            level: 'warn',
            event: 'oauth_dcr_rejected',
            status: error.status,
            error: error.code,
            error_description: error.message,
            ...(metadataSummary !== undefined ? { metadata: metadataSummary } : {}),
          }),
        );
        return c.json(
          {
            error: error.code,
            error_description: error.message,
          },
          error.status,
        );
      }

      return c.json(
        {
          error: 'server_error',
          error_description: 'Failed to persist client registration',
        },
        500,
      );
    }
  });
}
