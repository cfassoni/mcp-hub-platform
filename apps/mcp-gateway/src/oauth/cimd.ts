import type { IsoUtcTimestamp, IStorageDriver, OAuthClientRecord } from '@mcphub/core';
import { CimdValidationError, type CimdErrorCode } from './cimd-error.js';
import { assertPublicHttpsUrl } from './ssrf.js';

export { CimdValidationError };
export type { CimdErrorCode };

export const CIMD_MAX_URL_LENGTH = 2048;
export const CIMD_MAX_REDIRECTS = 3;
export const CIMD_FETCH_TIMEOUT_MS = 5_000;
export const CIMD_MAX_PAYLOAD_BYTES = 64 * 1024;
export const CIMD_CACHE_TTL_MS = 3_600_000;
export const DEFAULT_CIMD_MAX_CACHE_ENTRIES = 500;
export const CIMD_MAX_REDIRECT_URIS = 32;
export const CIMD_MAX_CLIENT_NAME_LENGTH = 256;
export const CIMD_USER_AGENT = 'mcp-hub-platform/0.1.0';

// eslint-disable-next-line no-control-regex
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;
const RFC6749_SCOPE_TOKEN_RE = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const ALLOWED_REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const LOOPBACK_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

/** Validated and normalized CIMD OAuth 2.1 public client representation. */
export interface ResolvedCimdClient {
  readonly clientId: string;
  readonly kind: 'cimd';
  readonly clientName?: string;
  readonly redirectUris: readonly string[];
  readonly scope?: string;
  readonly tokenEndpointAuthMethod: 'none';
  readonly expiresAt?: IsoUtcTimestamp;
}

/** Web-Standard fetch signature used by CIMD metadata resolution. */
export type CimdFetchFn = (input: string, init?: RequestInit) => Promise<Response>;

/** Configuration options for {@link createCimdValidator}. */
export interface CimdValidatorOptions {
  readonly fetchFn?: CimdFetchFn;
  readonly storage?: IStorageDriver;
  readonly now?: () => number;
  readonly cacheTtlMs?: number;
  readonly maxCacheEntries?: number;
  readonly timeoutMs?: number;
  readonly maxRedirects?: number;
  readonly maxPayloadBytes?: number;
}

/** Per-resolution options accepted by {@link ICimdValidator.resolveClient}. */
export interface ResolveCimdClientOptions {
  readonly forceRefresh?: boolean;
  readonly signal?: AbortSignal;
}

/** Client ID Metadata Document (CIMD) resolver and cache contract. */
export interface ICimdValidator {
  resolveClient(clientId: string, options?: ResolveCimdClientOptions): Promise<ResolvedCimdClient>;
  clearCache(): void;
}

/**
 * Parses and strictly validates a canonical HTTPS CIMD `client_id` URL before any network I/O.
 * Eliminates parser differentials by enforcing `clientId === url.href` and blocking dot-segments.
 */
export function parseCimdClientIdUrl(clientId: string): URL {
  if (
    typeof clientId !== 'string' ||
    clientId.length === 0 ||
    clientId.length > CIMD_MAX_URL_LENGTH ||
    clientId.trim() !== clientId ||
    CONTROL_CHAR_RE.test(clientId) ||
    clientId.includes('\\') ||
    clientId.includes('#')
  ) {
    throw new CimdValidationError('INVALID_CLIENT_ID', 'CIMD client_id is not a valid HTTPS URL');
  }

  let parsed: URL;
  try {
    parsed = new URL(clientId);
  } catch {
    throw new CimdValidationError('INVALID_CLIENT_ID', 'CIMD client_id is not a valid HTTPS URL');
  }

  const authorityEnd = clientId.indexOf('/', 'https://'.length);
  const rawPathname = authorityEnd === -1 ? '/' : clientId.slice(authorityEnd).split('?', 1)[0]!;
  for (const segment of rawPathname.split('/')) {
    const normalizedSegment = segment.replace(/%2e/gi, '.');
    if (normalizedSegment === '.' || normalizedSegment === '..') {
      throw new CimdValidationError(
        'INVALID_CLIENT_ID',
        'CIMD client_id must not contain dot-segments',
      );
    }
  }

  if (
    parsed.protocol !== 'https:' ||
    parsed.pathname.length <= 1 ||
    parsed.port !== '' ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    parsed.hash !== '' ||
    clientId !== parsed.href
  ) {
    throw new CimdValidationError(
      'INVALID_CLIENT_ID',
      'CIMD client_id must be a canonical HTTPS URL with a non-root path',
    );
  }

  return parsed;
}

/** Returns `true` when `clientId` satisfies the canonical CIMD HTTPS URL syntax contract. */
export function isCimdClientId(clientId: string): boolean {
  try {
    parseCimdClientIdUrl(clientId);
    return true;
  } catch {
    return false;
  }
}

function validateRedirectUri(rawUri: unknown): string {
  if (
    typeof rawUri !== 'string' ||
    rawUri.length === 0 ||
    rawUri.length > CIMD_MAX_URL_LENGTH ||
    /\s/.test(rawUri) ||
    CONTROL_CHAR_RE.test(rawUri) ||
    rawUri.includes('#')
  ) {
    throw new CimdValidationError('INVALID_METADATA', 'CIMD redirect_uris contains an invalid URI');
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUri);
  } catch {
    throw new CimdValidationError('INVALID_METADATA', 'CIMD redirect_uris contains an invalid URI');
  }

  if (parsed.username !== '' || parsed.password !== '' || parsed.hash !== '') {
    throw new CimdValidationError(
      'INVALID_METADATA',
      'CIMD redirect_uris must not contain credentials or fragments',
    );
  }

  if (parsed.protocol === 'https:') {
    return rawUri;
  }

  if (parsed.protocol === 'http:' && LOOPBACK_HOSTS.has(parsed.hostname)) {
    return rawUri;
  }

  throw new CimdValidationError(
    'INVALID_METADATA',
    'CIMD redirect_uris must use HTTPS or RFC 8252 loopback HTTP',
  );
}

function validateRequiredStringArrayMember(
  value: unknown,
  requiredMember: string,
  fieldName: string,
): void {
  if (!Array.isArray(value) || value.length === 0) {
    throw new CimdValidationError(
      'INVALID_METADATA',
      `CIMD ${fieldName} must be a non-empty string array`,
    );
  }

  let hasRequired = false;
  for (const item of value) {
    if (typeof item !== 'string') {
      throw new CimdValidationError(
        'INVALID_METADATA',
        `CIMD ${fieldName} must contain only strings`,
      );
    }
    if (item === requiredMember) {
      hasRequired = true;
    }
  }

  if (!hasRequired) {
    throw new CimdValidationError(
      'INVALID_METADATA',
      `CIMD ${fieldName} must include ${requiredMember}`,
    );
  }
}

/**
 * Strictly validates a parsed CIMD metadata JSON payload against OAuth 2.1 and
 * `draft-ietf-oauth-client-id-metadata-document` requirements, mapping it to {@link ResolvedCimdClient}.
 */
export function validateCimdMetadata(
  clientId: string,
  rawMetadata: unknown,
  expiresAt?: IsoUtcTimestamp,
): ResolvedCimdClient {
  if (typeof rawMetadata !== 'object' || rawMetadata === null || Array.isArray(rawMetadata)) {
    throw new CimdValidationError('INVALID_METADATA', 'CIMD metadata document must be an object');
  }

  const record = rawMetadata as Record<string, unknown>;

  if (typeof record.client_id !== 'string' || record.client_id !== clientId) {
    throw new CimdValidationError(
      'INVALID_METADATA',
      'CIMD metadata client_id must strictly match requested client_id',
    );
  }

  if ('client_secret' in record && record.client_secret !== undefined) {
    throw new CimdValidationError(
      'INVALID_METADATA',
      'CIMD metadata must not declare client_secret',
    );
  }

  const supportsNoneAuthMethod =
    record.token_endpoint_auth_method === undefined ||
    record.token_endpoint_auth_method === 'none' ||
    (Array.isArray(record.token_endpoint_auth_methods_supported) &&
      record.token_endpoint_auth_methods_supported.includes('none'));

  if (!supportsNoneAuthMethod) {
    throw new CimdValidationError(
      'INVALID_METADATA',
      'CIMD token_endpoint_auth_method must be none',
    );
  }

  if (
    !Array.isArray(record.redirect_uris) ||
    record.redirect_uris.length === 0 ||
    record.redirect_uris.length > CIMD_MAX_REDIRECT_URIS
  ) {
    throw new CimdValidationError(
      'INVALID_METADATA',
      'CIMD redirect_uris must contain between 1 and 32 entries',
    );
  }

  const redirectUris: string[] = [];
  for (const entry of record.redirect_uris) {
    redirectUris.push(validateRedirectUri(entry));
  }

  let clientName: string | undefined;
  if (record.client_name !== undefined) {
    if (typeof record.client_name !== 'string' || CONTROL_CHAR_RE.test(record.client_name)) {
      throw new CimdValidationError('INVALID_METADATA', 'CIMD client_name is invalid');
    }
    const trimmedName = record.client_name.trim();
    if (trimmedName.length === 0 || trimmedName.length > CIMD_MAX_CLIENT_NAME_LENGTH) {
      throw new CimdValidationError('INVALID_METADATA', 'CIMD client_name length is invalid');
    }
    clientName = trimmedName;
  }

  if (record.grant_types !== undefined) {
    validateRequiredStringArrayMember(record.grant_types, 'authorization_code', 'grant_types');
  }

  if (record.response_types !== undefined) {
    validateRequiredStringArrayMember(record.response_types, 'code', 'response_types');
  }

  let scope: string | undefined;
  if (record.scope !== undefined) {
    if (typeof record.scope !== 'string' || record.scope.length === 0) {
      throw new CimdValidationError('INVALID_METADATA', 'CIMD scope must be a non-empty string');
    }
    for (const token of record.scope.split(' ')) {
      if (!RFC6749_SCOPE_TOKEN_RE.test(token)) {
        throw new CimdValidationError('INVALID_METADATA', 'CIMD scope contains invalid tokens');
      }
    }
    scope = record.scope;
  }

  return {
    clientId,
    kind: 'cimd',
    ...(clientName !== undefined ? { clientName } : {}),
    redirectUris,
    ...(scope !== undefined ? { scope } : {}),
    tokenEndpointAuthMethod: 'none',
    ...(expiresAt !== undefined ? { expiresAt } : {}),
  };
}

function assertSafeIntegerOption(value: number, min: number, label: string): number {
  if (!Number.isSafeInteger(value) || value < min) {
    throw new RangeError(`${label} must be a safe integer >= ${min}`);
  }
  return value;
}

function resolveEffectiveTtlMs(cacheControl: string | null, defaultTtlMs: number): number {
  if (defaultTtlMs === 0 || cacheControl === null) {
    return defaultTtlMs;
  }

  let maxAgeMs: number | undefined;
  for (const rawDirective of cacheControl.split(',')) {
    const directive = rawDirective.trim().toLowerCase();
    if (directive === 'no-store') {
      return 0;
    }
    if (directive.startsWith('max-age=')) {
      const rawSeconds = directive.slice('max-age='.length).trim();
      if (/^\d+$/.test(rawSeconds)) {
        const seconds = Number(rawSeconds);
        maxAgeMs = seconds === 0 ? 0 : Math.min(defaultTtlMs, seconds * 1000);
      }
    }
  }

  return maxAgeMs ?? defaultTtlMs;
}

function resolveRedirectTarget(location: string | null, currentUrl: URL): URL {
  if (
    location === null ||
    location.trim().length === 0 ||
    location.length > CIMD_MAX_URL_LENGTH ||
    CONTROL_CHAR_RE.test(location) ||
    location.includes('\\') ||
    location.includes('#')
  ) {
    throw new CimdValidationError('INVALID_REDIRECT', 'CIMD redirect Location header is invalid');
  }

  const authorityMatch = /^(?:[a-zA-Z][a-zA-Z0-9+.-]*:)?\/\/([^/?#]*)/.exec(location);
  if (authorityMatch !== null) {
    const authority = authorityMatch[1] ?? '';
    if (authority.includes('@') || /:443$/.test(authority)) {
      throw new CimdValidationError(
        'INVALID_REDIRECT',
        'CIMD redirect target contains disallowed authority',
      );
    }
  }

  let nextUrl: URL;
  try {
    nextUrl = new URL(location, currentUrl);
  } catch {
    throw new CimdValidationError('INVALID_REDIRECT', 'CIMD redirect target is not a valid URL');
  }

  if (nextUrl.href.length > CIMD_MAX_URL_LENGTH) {
    throw new CimdValidationError(
      'INVALID_REDIRECT',
      'CIMD redirect target exceeds max URL length',
    );
  }

  return assertPublicHttpsUrl(nextUrl);
}

async function safeCancelStream(
  target: { cancel(): Promise<void> } | null | undefined,
): Promise<void> {
  if (target !== null && target !== undefined) {
    try {
      await target.cancel();
    } catch {
      // Ignore stream cancellation errors while tearing down rejected responses.
    }
  }
}

async function readBoundedJsonPayload(
  response: Response,
  maxPayloadBytes: number,
  signal: AbortSignal,
): Promise<unknown> {
  const rawContentType = response.headers.get('content-type');
  const mediaType = rawContentType?.split(';', 1)[0]?.trim().toLowerCase();
  if (mediaType !== 'application/json') {
    await safeCancelStream(response.body);
    throw new CimdValidationError(
      'INVALID_CONTENT_TYPE',
      'CIMD response Content-Type must be application/json',
    );
  }

  const rawContentLength = response.headers.get('content-length');
  if (rawContentLength !== null) {
    const trimmedLength = rawContentLength.trim();
    if (/^\d+$/.test(trimmedLength) && Number(trimmedLength) > maxPayloadBytes) {
      await safeCancelStream(response.body);
      throw new CimdValidationError(
        'PAYLOAD_TOO_LARGE',
        'CIMD response exceeds maximum allowed payload size',
      );
    }
  }

  if (response.body === null) {
    throw new CimdValidationError('INVALID_METADATA', 'CIMD response body is empty');
  }

  if (signal.aborted) {
    await safeCancelStream(response.body);
    throw new CimdValidationError('FETCH_ABORTED', 'CIMD metadata fetch was aborted');
  }

  const reader = response.body.getReader();
  const onAbort = (): void => {
    void safeCancelStream(reader);
  };
  signal.addEventListener('abort', onAbort, { once: true });

  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (signal.aborted) {
        throw new CimdValidationError('FETCH_ABORTED', 'CIMD metadata fetch was aborted');
      }
      if (done) {
        break;
      }
      if (totalBytes + value.byteLength > maxPayloadBytes) {
        await safeCancelStream(reader);
        throw new CimdValidationError(
          'PAYLOAD_TOO_LARGE',
          'CIMD response exceeds maximum allowed payload size',
        );
      }
      chunks.push(value);
      totalBytes += value.byteLength;
    }
  } finally {
    signal.removeEventListener('abort', onAbort);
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
    throw new CimdValidationError('INVALID_METADATA', 'CIMD response body is not valid UTF-8 JSON');
  }
}

function hydrateStoredCimdClient(
  existing: OAuthClientRecord,
  nowIso: IsoUtcTimestamp,
): ResolvedCimdClient | null {
  if (
    existing.expiresAt === undefined ||
    existing.expiresAt <= nowIso ||
    existing.tokenEndpointAuthMethod !== 'none' ||
    existing.redirectUris.length === 0
  ) {
    return null;
  }

  return {
    clientId: existing.clientId,
    kind: 'cimd',
    ...(existing.clientName !== undefined ? { clientName: existing.clientName } : {}),
    redirectUris: [...existing.redirectUris],
    ...(existing.scope !== undefined ? { scope: existing.scope } : {}),
    tokenEndpointAuthMethod: 'none',
    expiresAt: existing.expiresAt,
  };
}

interface CacheEntry {
  readonly client: ResolvedCimdClient;
  readonly expiresAtMs: number;
}

interface InFlightEntry {
  readonly promise: Promise<ResolvedCimdClient>;
  readonly abortIfUnused: () => void;
  waiters: number;
}

function awaitFlightWithSignal(
  entry: InFlightEntry,
  signal: AbortSignal | undefined,
): Promise<ResolvedCimdClient> {
  entry.waiters += 1;
  if (signal === undefined) {
    return entry.promise.finally(() => {
      entry.waiters -= 1;
    });
  }

  return new Promise<ResolvedCimdClient>((resolve, reject) => {
    let settled = false;

    const cleanup = (): void => {
      signal.removeEventListener('abort', onAbort);
      entry.waiters -= 1;
      if (entry.waiters === 0) {
        entry.abortIfUnused();
      }
    };

    const onAbort = (): void => {
      settled = true;
      cleanup();
      reject(new CimdValidationError('FETCH_ABORTED', 'CIMD metadata fetch was aborted'));
    };

    if (signal.aborted) {
      onAbort();
      return;
    }

    signal.addEventListener('abort', onAbort, { once: true });

    entry.promise.then(
      (client) => {
        if (!settled) {
          settled = true;
          cleanup();
          resolve(client);
        }
      },
      (error: unknown) => {
        if (!settled) {
          settled = true;
          cleanup();
          reject(error);
        }
      },
    );
  });
}

/**
 * Creates a pure Web-Standards CIMD validator with bounded LRU memory cache,
 * singleflight deduplication, strict Anti-SSRF redirect guards, and optional `IStorageDriver` sync.
 */
export function createCimdValidator(options?: CimdValidatorOptions): ICimdValidator {
  const fetchFn: CimdFetchFn = options?.fetchFn ?? globalThis.fetch;
  const storage = options?.storage;
  const now = options?.now ?? Date.now;
  const cacheTtlMs = assertSafeIntegerOption(
    options?.cacheTtlMs ?? CIMD_CACHE_TTL_MS,
    0,
    'cacheTtlMs',
  );
  const maxCacheEntries = assertSafeIntegerOption(
    options?.maxCacheEntries ?? DEFAULT_CIMD_MAX_CACHE_ENTRIES,
    0,
    'maxCacheEntries',
  );
  const timeoutMs = assertSafeIntegerOption(
    options?.timeoutMs ?? CIMD_FETCH_TIMEOUT_MS,
    1,
    'timeoutMs',
  );
  const maxRedirects = assertSafeIntegerOption(
    options?.maxRedirects ?? CIMD_MAX_REDIRECTS,
    0,
    'maxRedirects',
  );
  const maxPayloadBytes = assertSafeIntegerOption(
    options?.maxPayloadBytes ?? CIMD_MAX_PAYLOAD_BYTES,
    1,
    'maxPayloadBytes',
  );

  const cache = new Map<string, CacheEntry>();
  const inFlight = new Map<string, InFlightEntry>();

  const setCacheEntry = (
    clientId: string,
    client: ResolvedCimdClient,
    expiresAtMs: number,
  ): void => {
    if (maxCacheEntries === 0) {
      return;
    }
    cache.delete(clientId);
    while (cache.size >= maxCacheEntries) {
      const oldestKey = cache.keys().next().value;
      if (oldestKey !== undefined) {
        cache.delete(oldestKey);
      }
    }
    cache.set(clientId, { client, expiresAtMs });
  };

  const fetchMetadataDocument = async (
    initialUrl: URL,
    flightSignal: AbortSignal,
  ): Promise<{ readonly rawMetadata: unknown; readonly cacheControl: string | null }> => {
    if (flightSignal.aborted) {
      throw new CimdValidationError('FETCH_ABORTED', 'CIMD metadata fetch was aborted');
    }

    const timeoutController = new AbortController();
    let timedOut = false;

    const mapFetchError = (error: unknown): CimdValidationError => {
      if (timedOut) {
        return new CimdValidationError('FETCH_TIMEOUT', 'CIMD metadata request timed out');
      }
      if (flightSignal.aborted) {
        return new CimdValidationError('FETCH_ABORTED', 'CIMD metadata fetch was aborted');
      }
      if (error instanceof CimdValidationError) {
        return error;
      }
      return new CimdValidationError('FETCH_FAILED', 'CIMD metadata request failed');
    };

    const onFlightAbort = (): void => {
      timeoutController.abort();
    };
    flightSignal.addEventListener('abort', onFlightAbort, { once: true });

    const timer = setTimeout(() => {
      timedOut = true;
      timeoutController.abort();
    }, timeoutMs);

    try {
      let currentUrl = initialUrl;
      let redirectCount = 0;

      while (true) {
        let response: Response;
        try {
          response = await fetchFn(currentUrl.href, {
            method: 'GET',
            redirect: 'manual',
            signal: timeoutController.signal,
            headers: {
              accept: 'application/json',
              'user-agent': CIMD_USER_AGENT,
            },
          });
        } catch (error) {
          throw mapFetchError(error);
        }

        if (response.status >= 300 && response.status < 400) {
          await safeCancelStream(response.body);
          if (!ALLOWED_REDIRECT_STATUSES.has(response.status)) {
            throw new CimdValidationError(
              'INVALID_REDIRECT',
              'CIMD endpoint returned an unsupported redirect status',
            );
          }
          if (redirectCount >= maxRedirects) {
            throw new CimdValidationError(
              'TOO_MANY_REDIRECTS',
              'CIMD metadata exceeded maximum redirect hops',
            );
          }
          redirectCount += 1;
          currentUrl = resolveRedirectTarget(response.headers.get('location'), currentUrl);
          continue;
        }

        if (response.status !== 200) {
          await safeCancelStream(response.body);
          throw new CimdValidationError(
            'FETCH_FAILED',
            'CIMD endpoint returned a non-200 HTTP status',
          );
        }

        const cacheControl = response.headers.get('cache-control');
        let rawMetadata: unknown;
        try {
          rawMetadata = await readBoundedJsonPayload(
            response,
            maxPayloadBytes,
            timeoutController.signal,
          );
        } catch (error) {
          throw mapFetchError(error);
        }

        return { rawMetadata, cacheControl };
      }
    } finally {
      clearTimeout(timer);
      flightSignal.removeEventListener('abort', onFlightAbort);
    }
  };

  const resolveUncached = async (
    clientId: string,
    clientUrl: URL,
    forceRefresh: boolean,
    flightSignal: AbortSignal,
  ): Promise<ResolvedCimdClient> => {
    if (storage !== undefined) {
      const existing = await storage.getOAuthClient(clientId);
      if (existing !== null && existing.kind !== 'cimd') {
        throw new CimdValidationError(
          'CIMD_CLIENT_CONFLICT',
          'OAuth client_id belongs to a non-CIMD client registration',
        );
      }

      if (!forceRefresh && existing !== null) {
        const nowMs = now();
        const hydrated = hydrateStoredCimdClient(existing, new Date(nowMs).toISOString());
        if (hydrated !== null) {
          const expiresAtMs = Math.min(nowMs + cacheTtlMs, Date.parse(existing.expiresAt!));
          if (expiresAtMs > nowMs) {
            setCacheEntry(clientId, hydrated, expiresAtMs);
          }
          return hydrated;
        }
      }
    }

    const { rawMetadata, cacheControl } = await fetchMetadataDocument(clientUrl, flightSignal);
    const resolvedNowMs = now();
    const effectiveTtlMs = resolveEffectiveTtlMs(cacheControl, cacheTtlMs);
    const expiresAtIso =
      effectiveTtlMs > 0 ? new Date(resolvedNowMs + effectiveTtlMs).toISOString() : undefined;

    const client = validateCimdMetadata(clientId, rawMetadata, expiresAtIso);

    if (effectiveTtlMs > 0) {
      setCacheEntry(clientId, client, resolvedNowMs + effectiveTtlMs);

      if (storage !== undefined) {
        const latest = await storage.getOAuthClient(clientId);
        if (latest !== null && latest.kind !== 'cimd') {
          throw new CimdValidationError(
            'CIMD_CLIENT_CONFLICT',
            'OAuth client_id belongs to a non-CIMD client registration',
          );
        }

        await storage.upsertOAuthClient({
          clientId: client.clientId,
          kind: 'cimd',
          ...(client.clientName !== undefined ? { clientName: client.clientName } : {}),
          redirectUris: [...client.redirectUris],
          ...(client.scope !== undefined ? { scope: client.scope } : {}),
          tokenEndpointAuthMethod: 'none',
          expiresAt: expiresAtIso!,
          nowIso: new Date(resolvedNowMs).toISOString(),
        });
      }
    }

    return client;
  };

  return {
    async resolveClient(
      clientId: string,
      resolveOptions?: ResolveCimdClientOptions,
    ): Promise<ResolvedCimdClient> {
      if (resolveOptions?.signal?.aborted) {
        throw new CimdValidationError('FETCH_ABORTED', 'CIMD metadata fetch was aborted');
      }

      const clientUrl = parseCimdClientIdUrl(clientId);
      assertPublicHttpsUrl(clientUrl);

      const forceRefresh = resolveOptions?.forceRefresh === true;
      if (!forceRefresh) {
        const nowMs = now();
        const cached = cache.get(clientId);
        if (cached !== undefined) {
          if (cached.expiresAtMs > nowMs) {
            cache.delete(clientId);
            cache.set(clientId, cached);
            return cached.client;
          }
          cache.delete(clientId);
        }
      }

      let entry = inFlight.get(clientId);
      if (entry === undefined) {
        const flightController = new AbortController();
        const promise = resolveUncached(
          clientId,
          clientUrl,
          forceRefresh,
          flightController.signal,
        ).finally(() => {
          inFlight.delete(clientId);
        });
        promise.catch(() => undefined);
        entry = {
          promise,
          waiters: 0,
          abortIfUnused: () => {
            flightController.abort();
          },
        };
        inFlight.set(clientId, entry);
      }

      return awaitFlightWithSignal(entry, resolveOptions?.signal);
    },

    clearCache(): void {
      cache.clear();
    },
  };
}
