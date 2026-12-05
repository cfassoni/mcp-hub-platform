# Architecture & Security Specification: OAuth 2.1 Handshake with PKCE S256 & Token Exchange (`TSK-02.6` / #30)

- **Task:** `TSK-02.6` (GitHub Issue `#30`)
- **Tier:** Complex (`AGENTS.md §0`)
- **Status:** Accepted (Approved by PO on 2026-12-01)
- **Target Workspace:** `apps/mcp-gateway` (`@mcphub/gateway`)
- **Canonical Standards & References:**
  - `AGENTS.md` (Protocol Fidelity, Isomorphic Runtime Portability, Security & Error Handling)
  - `docs/rules/core-invariants.md` §§1, 2, 4, 6
  - `docs/architecture/mcp-core-contracts.md` (`IStorageDriver`, `OAuthClientKind`, `OAuthClientRecord`, `OAuthAuthCodeRecord`, `SaveAuthCodeInput`, `OAuthTokenRecord`, `IssueAccessTokenInput`, `IsoUtcTimestamp`, `isValidPluginSlug`, `assertValidPluginSlug`)
  - `docs/architecture/cimd-anti-ssrf.md` (`ICimdValidator`, `ResolvedCimdClient`, `isCimdClientId`, `CimdValidationError`)
  - `tsconfig.base.json` (`strict`, `noUncheckedIndexedAccess`, `noImplicitOverride`, `isolatedModules`, `verbatimModuleSyntax`, `NodeNext` ESM)
  - `eslint.config.js` (`typescript-eslint` recommended — zero `any`, zero `{}` empty object types)
  - [OAuth 2.1 (`draft-ietf-oauth-v2-1`)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1)
  - [RFC 7636](https://datatracker.ietf.org/doc/html/rfc7636) (Proof Key for Code Exchange by OAuth Public Clients — `S256`)
  - [RFC 8707](https://datatracker.ietf.org/doc/html/rfc8707) (Resource Indicators for OAuth 2.0)
  - [RFC 6749](https://datatracker.ietf.org/doc/html/rfc6749) (OAuth 2.0 Authorization Framework — §3.3 Scope, §4.1.2.1 Error Response, §5.2 Token Error Response)
  - [RFC 6750](https://datatracker.ietf.org/doc/html/rfc6750) (Bearer Token Usage)

---

## 1. Scope & Explicit Non-Scope

### 1.1 Scope

Defines the OAuth 2.1 authorization and token exchange handshake (`GET /oauth/authorize` and `POST /oauth/token`) for `@mcphub/gateway` using strictly Web Standards (`Request`, `Response`, `crypto.subtle`, `crypto.getRandomValues`, `TextEncoder`/`TextDecoder`, `URL`, `URLSearchParams`) with zero `node:*`, zero `process.env`, zero `Buffer`, and zero `/* v8 ignore */`:

1. **Cryptographic & PKCE `S256` Primitives (`apps/mcp-gateway/src/oauth/pkce.ts`):** RFC 7636 `code_verifier` and `S256` `code_challenge` validation, SHA-256 `S256` derivation, constant-time challenge verification, cryptographically random opaque token generation, and SHA-256 hex digest hashing.
2. **Universal Client Triad Resolution (`apps/mcp-gateway/src/oauth/client-resolver.ts`):** Deterministic resolution across Static (`chatgpt`), CIMD (HTTPS metadata document via `ICimdValidator`), and DCR (`kind === 'dcr'` via `IStorageDriver`) clients, enforcing exact `redirect_uri` membership and fail-closed isolation.
3. **OAuth 2.1 Handshake Routes & `TSK-02.7` Seam (`apps/mcp-gateway/src/oauth/handshake.ts`):**
   - Strict RFC 8707 `resource` -> `pluginSlug` resolution anchored to `APP_BASE_URL`.
   - `GET /oauth/authorize` implementing OAuth 2.1 §4.1.2.1 two-phase error boundaries, mandatory PKCE `S256`, clean `OAuthAuthorizeHandler` consent seam, exported `issueAuthorizationCode`, and exported `buildAuthorizeErrorRedirect`.
   - `POST /oauth/token` enforcing `application/x-www-form-urlencoded`, `8 KB` streaming body cap, atomic single-use auth code consumption (`storage.consumeAuthCode`), constant-time PKCE `S256` verification, RFC 8707 `resource` verification, hashed 256-bit Bearer token issuance (`storage.issueAccessToken`), and user activity tracking (`storage.touchUserActivity`).
4. **Gateway Wiring & Barrel Exports (`apps/mcp-gateway/src/index.ts`):** Extends `GatewayAppOptions`, wires `registerOAuthHandshakeRoutes` inside `createApp` (consuming `cimdValidator`), and re-exports public handshake, PKCE, and client-resolver APIs.

### 1.2 Explicit Non-Scope

- `mcphub_session` SSO cookie issuance/validation, login UI, 1-click consent HTML view, and account switching (`TSK-02.7`).
- Cross-driver token auto-rotation policy verification (`TSK-02.8`). (Note: `IStorageDriver.issueAccessToken` already revokes prior active tokens for `(userId, clientId)` atomically per `docs/architecture/mcp-core-contracts.md §3.4`.)
- `/:slug/mcp` Bearer verification, plugin dispatch, and Streamable HTTP transport (`TSK-03.1`–`TSK-03.3`).
- Refresh tokens (`grant_type=refresh_token`), token introspection, or token revocation endpoints.
- Confidential `client_secret` authentication (`client_secret_post` or `client_secret_basic` with non-empty secrets).
- Any schema or interface changes to `IStorageDriver` (`packages/mcp-core/src/contracts/storage.ts`) or `packages/mcp-core/src/index.ts`. (Note: `packages/mcp-core/src/crypto/base64url.ts` is internal to `@mcphub/core` and not exported from `packages/mcp-core/src/index.ts`, so `pkce.ts` implements self-contained Web-Standards Base64url encoding.)
- Third-party runtime dependencies (`apps/mcp-gateway/package.json` adds zero new dependencies).

---

## 2. Cryptographic & PKCE `S256` Primitives (`apps/mcp-gateway/src/oauth/pkce.ts`)

`apps/mcp-gateway/src/oauth/pkce.ts` MUST be 100% pure Web Standards (zero `node:*`, zero `process.env`, zero `Buffer`).

### 2.1 Constants & Syntactic Patterns

| Constant | Value | Purpose |
| :--- | :--- | :--- |
| `PKCE_CODE_VERIFIER_MIN_LENGTH` | `43` | RFC 7636 §4.1 minimum verifier length. |
| `PKCE_CODE_VERIFIER_MAX_LENGTH` | `128` | RFC 7636 §4.1 maximum verifier length. |
| `PKCE_CODE_VERIFIER_REGEX` | `/^[A-Za-z0-9._~-]{43,128}$/` | RFC 7636 §4.1 unreserved character set (`ALPHA / DIGIT / "-" / "." / "_" / "~"`). |
| `PKCE_CODE_CHALLENGE_S256_LENGTH` | `43` | Length of an unpadded Base64url-encoded 256-bit SHA-256 digest. |
| `PKCE_CODE_CHALLENGE_S256_REGEX` | `/^[A-Za-z0-9_-]{43}$/` | Strict unpadded Base64url 43-character `S256` challenge syntax. |
| `DEFAULT_OPAQUE_TOKEN_BYTES` | `32` | Default 256-bit entropy for auth codes and Bearer access tokens. |

### 2.2 Exported Primitives

```ts
export function isValidCodeVerifier(verifier: string): boolean;
export function isValidCodeChallengeS256(challenge: string): boolean;
export function computeCodeChallengeS256(codeVerifier: string): Promise<string>;
export function verifyCodeChallengeS256(
  codeVerifier: string,
  expectedChallenge: string,
): Promise<boolean>;
export function generateOpaqueToken(byteLength?: number): string;
export function hashOpaqueToken(raw: string): Promise<string>;
```

### 2.3 Behavioral Invariants (`2.3`)

1. **`isValidCodeVerifier(verifier)`:** Returns `true` iff `typeof verifier === 'string' && PKCE_CODE_VERIFIER_REGEX.test(verifier)`.
2. **`isValidCodeChallengeS256(challenge)`:** Returns `true` iff `typeof challenge === 'string' && PKCE_CODE_CHALLENGE_S256_REGEX.test(challenge)`.
3. **`computeCodeChallengeS256(codeVerifier)`:**
   - Rejects invalid verifiers synchronously (before hashing) by throwing `RangeError('code_verifier must satisfy RFC 7636 length (43..128) and character rules')`.
   - Encodes `codeVerifier` with `new TextEncoder().encode(codeVerifier)`, digests via `crypto.subtle.digest('SHA-256', bytes)`, and encodes the 32-byte digest into strict unpadded Base64url (`A-Z`, `a-z`, `0-9`, `-`, `_`, length `43`) using `Uint8Array` + `TextDecoder` (zero `Buffer`).
4. **`verifyCodeChallengeS256(codeVerifier, expectedChallenge)`:**
   - Returns `false` if `!isValidCodeVerifier(codeVerifier)` or `!isValidCodeChallengeS256(expectedChallenge)`.
   - Computes `const computed = await computeCodeChallengeS256(codeVerifier)`.
   - Compares `computed` and `expectedChallenge` in **constant time** by accumulating `diff |= computed.charCodeAt(i) ^ expectedChallenge.charCodeAt(i)` across all indices without short-circuiting on character mismatch, returning `diff === 0`.
5. **`generateOpaqueToken(byteLength = DEFAULT_OPAQUE_TOKEN_BYTES)`:**
   - Validates `Number.isSafeInteger(byteLength) && byteLength >= 16 && byteLength <= 256`; throws `RangeError` otherwise (preventing low-entropy token generation).
   - Allocates `new Uint8Array(byteLength)`, fills with `crypto.getRandomValues(bytes)`, and returns strict unpadded Base64url (e.g., `43` URL-safe characters for `32` bytes).
6. **`hashOpaqueToken(raw)`:**
   - Validates `typeof raw === 'string' && raw.length > 0`; throws `RangeError` on empty strings.
   - Encodes via `new TextEncoder().encode(raw)`, computes `crypto.subtle.digest('SHA-256', bytes)`, and formats each byte as `byte.toString(16).padStart(2, '0')` into a lowercase 64-character hex string (`^[0-9a-f]{64}$`).

---

## 3. Universal Client Triad Resolution (`apps/mcp-gateway/src/oauth/client-resolver.ts`)

Every authorization request MUST deterministically resolve `(clientId, redirectUri)` across the Universal Client Triad (`docs/rules/core-invariants.md §2`) using fail-closed precedence.

### 3.1 Public Types & Error Boundary

```ts
import type { IStorageDriver, OAuthClientKind } from '@mcphub/core';
import type { ICimdValidator } from './cimd.js';

export type ClientResolutionErrorCode = 'invalid_client' | 'invalid_redirect_uri' | 'server_error';

export class ClientResolutionError extends Error {
  override readonly name = 'ClientResolutionError';
  readonly code: ClientResolutionErrorCode;

  constructor(code: ClientResolutionErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

export interface ResolvedOAuthClient {
  readonly clientId: string;
  readonly kind: OAuthClientKind;
  readonly clientName?: string;
  readonly redirectUri: string;
  readonly scope?: string;
  readonly tokenEndpointAuthMethod: 'none';
}

export interface ResolveOAuthClientOptions {
  readonly storage: IStorageDriver;
  readonly cimdValidator: ICimdValidator;
  readonly signal?: AbortSignal;
}

export function resolveOAuthClient(
  clientId: string,
  redirectUri: string,
  options: ResolveOAuthClientOptions,
): Promise<ResolvedOAuthClient>;
```

**Error Hygiene (`3.1`):** `ClientResolutionError` MUST NOT accept or retain a `cause` property and MUST emit fixed, sanitized messages without echoing internal IPs, DNS records, CIMD response bodies, or storage exceptions.

### 3.2 Deterministic Precedence & Fail-Closed Rules

```text
  (clientId, redirectUri)
     │
     ├─ 1. Non-empty clientId & syntactic redirectUri check (<= 2048 chars, no whitespace/ctrl/#)
     │
     ├─ 2. isStaticClientId(clientId) === true
     │      └─► assertAllowedStaticRedirectUri(clientId, redirectUri)
     │            ├─ throws StaticClientValidationError('invalid_redirect_uri') ─► ClientResolutionError('invalid_redirect_uri')
     │            └─ ok ─► { clientId: 'chatgpt', kind: 'static', clientName: 'ChatGPT', redirectUri, tokenEndpointAuthMethod: 'none' }
     │
     ├─ 3. else if isCimdClientId(clientId) === true
     │      └─► cimdValidator.resolveClient(clientId, { signal? })
     │            ├─ throws CimdValidationError (ANY code, incl. SSRF_BLOCKED) ─► ClientResolutionError('invalid_client') [NO FALLTHROUGH]
     │            ├─ unexpected non-Cimd error ─► ClientResolutionError('server_error')
     │            └─ ok ─► exact redirectUris.includes(redirectUri)?
     │                      ├─ false ─► ClientResolutionError('invalid_redirect_uri')
     │                      └─ true  ─► { clientId, kind: 'cimd', clientName?, redirectUri, scope?, tokenEndpointAuthMethod: 'none' }
     │
     └─ 4. else (DCR lookup)
            └─► storage.getOAuthClient(clientId)
                  ├─ null OR stored.kind !== 'dcr' ─► ClientResolutionError('invalid_client')
                  ├─ stored.tokenEndpointAuthMethod !== undefined && !== 'none' ─► ClientResolutionError('invalid_client')
                  └─ exact stored.redirectUris.includes(redirectUri)?
                       ├─ false ─► ClientResolutionError('invalid_redirect_uri')
                       └─ true  ─► { clientId, kind: 'dcr', clientName?, redirectUri, scope?, tokenEndpointAuthMethod: 'none' }
```

### 3.3 Critical Security Guarantees (`3.3`)

1. **No CIMD Fallthrough:** Because `isCimdClientId('https://127.0.0.1/client.json')` returns `true` (`docs/architecture/cimd-anti-ssrf.md §2.2`), SSRF-targeted or unreachable HTTPS client URLs are routed strictly into `cimdValidator.resolveClient` and rejected fail-closed with `ClientResolutionError('invalid_client')`. They NEVER fall through to `storage.getOAuthClient` or static clients.
2. **Strict `kind === 'dcr'` Isolation:** In branch 4, any stored `oauth_clients` row whose `kind !== 'dcr'` (such as a cached `'cimd'` entry or `'static'` row) MUST be rejected with `ClientResolutionError('invalid_client')`. A non-DCR row can never masquerade as a DCR client.
3. **Exact `redirect_uri` Membership (with RFC 8252 §7.3 Loopback Ephemeral Ports):** For CIMD and DCR, `redirect_uri` MUST match an entry in `redirectUris` by strict string equality (`===`) — no trailing-slash normalization, no case folding, and no wildcard matching — except per RFC 8252 Section 7.3 when the registered URI is an `http:` loopback URL (`127.0.0.1`, `localhost`, `[::1]`) with no explicit port, in which case an incoming `http:` URL with the exact same hostname, pathname, query, and an explicit ephemeral port (`1`–`65535`) is accepted. For Static (`chatgpt`), validation delegates to `assertAllowedStaticRedirectUri` (`https://chat.openai.com/aip/...` or `https://chatgpt.com/aip/...`).
4. **Pre-Lookup Input Guards:** Empty or oversized (`> 2048` chars) `clientId` or control-char/whitespace `clientId` fails immediately with `invalid_client`; empty, oversized (`> 2048` chars), whitespace, control-char, or `#`-containing `redirectUri` fails with `invalid_redirect_uri` (after `clientId` non-empty check).

---

## 4. RFC 8707 `resource` -> `pluginSlug` Resolution

Because every `OAuthAuthCodeRecord` and `OAuthTokenRecord` in `IStorageDriver` is scoped to `(userId, clientId, pluginSlug)`, the handshake binds each authorization code and access token to a single validated `pluginSlug`.

### 4.1 Signature & Contract

```ts
export interface ResolvedResourceTarget {
  readonly pluginSlug: string;
  readonly resourceUri: string;
}

export function resolveResourcePluginSlug(
  resourceParam: string | undefined,
  appBaseUrl: string,
  defaultPluginSlug?: string,
): ResolvedResourceTarget;
```

### 4.2 Validation Rules (`4.2`)

1. **When `resourceParam === undefined` (Parameter Omitted):**
   - If `defaultPluginSlug !== undefined` (already validated via `assertValidPluginSlug` at route registration): returns `{ pluginSlug: defaultPluginSlug, resourceUri: resolvePublicUrl(appBaseUrl, `/${defaultPluginSlug}/mcp`) }`.
   - Otherwise: throws `OAuthResourceError('invalid_request', 'resource parameter is required')` (fail-closed).
2. **When `resourceParam !== undefined` (Parameter Present, including `''`):**
   - Rejects empty string, length `> 2048`, whitespace, ASCII control chars (`\u0000-\u001f`, `\u007f`), backslashes `\`, `?` (query string), or `#` (fragment) -> `invalid_target`.
   - Parses via `new URL(resourceParam)` (invalid URL -> `invalid_target`).
   - Rejects embedded credentials (`parsed.username !== '' || parsed.password !== ''`), non-empty `parsed.search`, or non-empty `parsed.hash` -> `invalid_target`.
   - Enforces strict origin equality: `parsed.origin === parseAppBaseUrl(appBaseUrl)` AND `resourceParam === parsed.href` (rejects cross-origin targets, `http:` downgrades, explicit `:443`, non-default ports, uppercase hosts, and dot-segment path traversal).
   - Enforces exact pathname shape `/^\/([a-z0-9-]+)\/mcp$/` and `isValidPluginSlug(slug)` (1..64 lowercase alphanumeric segments separated by single hyphens, rejecting `--`, leading/trailing `-`, extra path segments, or trailing slash). On mismatch -> `invalid_target`.
   - Returns `{ pluginSlug: slug, resourceUri: parsed.href }`.

---

## 5. `GET /oauth/authorize` Contract & `TSK-02.7` Seam (`apps/mcp-gateway/src/oauth/handshake.ts`)

### 5.1 Constants & Types

```ts
export const AUTH_CODE_TTL_SECONDS = 120;
export const AUTHORIZE_MAX_STATE_LENGTH = 4096;
export const AUTHORIZE_MAX_SCOPE_LENGTH = 1024;

export type OAuthAuthorizeErrorCode =
  | 'invalid_request'
  | 'unauthorized_client'
  | 'access_denied'
  | 'unsupported_response_type'
  | 'invalid_scope'
  | 'server_error'
  | 'temporarily_unavailable'
  | 'invalid_target';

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

export interface OAuthAuthorizeHandlerContext {
  readonly request: Request;
  readonly appBaseUrl: string;
  readonly storage: IStorageDriver;
  readonly authorizeRequest: ValidatedAuthorizeRequest;
  readonly now: () => number;
}

export type OAuthAuthorizeHandler = (
  context: OAuthAuthorizeHandlerContext,
) => Promise<Response> | Response;
```

### 5.2 Fail-Closed Configuration Guard

Before inspecting query parameters, `GET /oauth/authorize` sets `Cache-Control: no-store` and checks:
- If `appBaseUrl` is unconfigured (`undefined`) -> `503` JSON `{ error: 'server_misconfigured', error_description: 'APP_BASE_URL is not configured' }`.
- If `storage` is unconfigured (`undefined`) -> `503` JSON `{ error: 'server_misconfigured', error_description: 'Storage driver is not configured' }`.

### 5.3 Strict Two-Phase OAuth 2.1 §4.1.2.1 Error Boundary

1. **Phase 1 — Unverified Client or Redirect URI (NEVER Redirects — Direct `400` JSON):**
   - Parse query string via `new URL(c.req.url).searchParams` (only `searchParams` is read; origin/host of `c.req.url` is never trusted).
   - Reject duplicated `client_id` or duplicated `redirect_uri` (`searchParams.getAll(...).length > 1`) with `400` JSON `{ error: 'invalid_request', error_description: 'Duplicate client_id or redirect_uri parameter' }`.
   - Require non-empty `client_id` and non-empty `redirect_uri`; if either is missing -> `400` JSON `{ error: 'invalid_request', error_description: 'client_id and redirect_uri are required' }`.
   - Resolve `(client_id, redirect_uri)` via `resolveOAuthClient(clientId, redirectUri, { storage, cimdValidator })`:
     - On `ClientResolutionError('invalid_client' | 'invalid_redirect_uri')` -> `400` JSON `{ error: err.code, error_description: err.message }`.
     - On `ClientResolutionError('server_error')` or unexpected error -> `500` JSON `{ error: 'server_error', error_description: 'Failed to resolve OAuth client' }`.
   - Until Phase 1 completes, the server MUST NEVER issue a `302` redirect (preventing open-redirect phishing).

2. **Phase 2 — Verified `(client, redirectUri)` (Redirects `302 Found` with `Cache-Control: no-store`):**
   - **State Validation (First):** Extract `state` (`searchParams.getAll('state')`). If present with count `> 1`, length `=== 0` or `> AUTHORIZE_MAX_STATE_LENGTH` (`4096`), or containing ASCII control chars (`\u0000-\u001f`, `\u007f`), fail with `buildAuthorizeErrorRedirect(redirectUri, 'invalid_request', 'Invalid state parameter')` (omitting untrusted `state`). Otherwise retain `validatedState`.
   - **Duplicate Query Parameter Guard:** For every key in `searchParams.keys()`, if `searchParams.getAll(key).length > 1`, redirect with `error=invalid_request` (preserving `validatedState`).
   - **`response_type`:** Must equal `'code'`. If omitted -> `invalid_request`; if present and `!== 'code'` -> `unsupported_response_type`.
   - **`code_challenge_method`:** Must strictly equal `'S256'`. Strictly rejects `'plain'` and omitted values with `invalid_request` (`PKCE S256 is required`).
   - **`code_challenge`:** Required and MUST satisfy `isValidCodeChallengeS256(codeChallenge)` (`^[A-Za-z0-9_-]{43}$`); otherwise `invalid_request`.
   - **`resource`:** Validate via `resolveResourcePluginSlug(resourceParam, normalizedBaseUrl, defaultPluginSlug)`. Invalid resource -> `invalid_target`; omitted without `defaultPluginSlug` -> `invalid_request`.
   - **Optional `scope`:**
     - If omitted: normalized `scope = ''`.
     - If present: MUST be non-empty, `<= AUTHORIZE_MAX_SCOPE_LENGTH` (`1024`), single ASCII space-delimited RFC 6749 §3.3 tokens (`/^[\x21\x23-\x5B\x5D-\x7E]+$/`, no leading/trailing/double spaces). Invalid syntax -> `invalid_scope`.
     - If `options.scopesSupported` is provided and non-empty: every requested token MUST belong to `scopesSupported`; otherwise -> `invalid_scope`.

### 5.4 Consent Seam, Helpers & Fail-Closed Default (`authorizeHandler`)

```ts
export interface IssueAuthorizationCodeInput {
  readonly storage: IStorageDriver;
  readonly userId: string;
  readonly authorizeRequest: ValidatedAuthorizeRequest;
  readonly now?: () => number;
  readonly ttlSeconds?: number;
  readonly generateCode?: () => string;
}

export function issueAuthorizationCode(input: IssueAuthorizationCodeInput): Promise<Response>;

export function buildAuthorizeErrorRedirect(
  redirectUri: string,
  error: OAuthAuthorizeErrorCode,
  errorDescription: string,
  state?: string,
): Response;
```

1. **`issueAuthorizationCode(input)`:**
   - Validates non-empty `userId` and safe integer `ttlSeconds` (`1..600`, default `AUTH_CODE_TTL_SECONDS = 120`).
   - Generates `rawCode = (input.generateCode ?? (() => generateOpaqueToken(32)))()` and computes `codeHash = await hashOpaqueToken(rawCode)`.
   - Persists ONLY `codeHash` via `await input.storage.saveAuthCode({ codeHash, clientId: authorizeRequest.client.clientId, userId: input.userId, pluginSlug: authorizeRequest.pluginSlug, redirectUri: authorizeRequest.redirectUri, codeChallenge: authorizeRequest.codeChallenge, codeChallengeMethod: 'S256', scope: authorizeRequest.scope, expiresAt, createdAt })`.
   - Appends `code` (and `state` when defined) onto `new URL(authorizeRequest.redirectUri).searchParams` (preserving any pre-existing query parameters on `redirectUri`).
   - Returns `302 Found` with `Location` and `Cache-Control: no-store`.
2. **`buildAuthorizeErrorRedirect(redirectUri, error, errorDescription, state?)`:**
   - Appends `error`, `error_description`, and optional `state` onto `new URL(redirectUri).searchParams`.
   - Returns `302 Found` with `Location` and `Cache-Control: no-store`.
3. **Default When `authorizeHandler` Is Unconfigured:**
   - **Choice:** Fail closed via `buildAuthorizeErrorRedirect(validated.redirectUri, 'access_denied', 'Interactive authorization handler is not configured', validated.state)` (`302 Found`, `Cache-Control: no-store`).
   - **Rationale:** `503 server_misconfigured` is reserved for missing runtime infrastructure (`appBaseUrl` or `storage`). When infrastructure is configured before `TSK-02.7` supplies an interactive SSO/consent handler, Phase 1 and Phase 2 OAuth 2.1 validation still execute completely and any valid client request fails closed with a standards-compliant OAuth 2.1 §4.1.2.1 `access_denied` redirect—never issuing a code without an authenticated `userId`.
4. **Handler Exception Guard:** Any unexpected throw from `authorizeHandler` or `saveAuthCode` during Phase 2 is caught and converted to `buildAuthorizeErrorRedirect(validated.redirectUri, 'server_error', 'Authorization failed', validated.state)` without leaking internal errors.

---

## 6. `POST /oauth/token` Contract (`apps/mcp-gateway/src/oauth/handshake.ts`)

### 6.1 Constants & Error Codes

```ts
export const TOKEN_MAX_PAYLOAD_BYTES = 8 * 1024;
export const ACCESS_TOKEN_TTL_SECONDS = 3600;

export type OAuthTokenErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'unsupported_grant_type'
  | 'invalid_target'
  | 'server_error'
  | 'server_misconfigured';
```

Every response from `POST /oauth/token` (success and all 4xx/5xx errors) MUST emit:
- `Cache-Control: no-store`
- `Pragma: no-cache`

### 6.2 Request Validation & Atomic Token Exchange Sequence

1. **Fail-Closed Infrastructure Guard:**
   - Missing `appBaseUrl` -> `503` JSON `{ error: 'server_misconfigured', error_description: 'APP_BASE_URL is not configured' }`.
   - Missing `storage` -> `503` JSON `{ error: 'server_misconfigured', error_description: 'Storage driver is not configured' }`.
2. **Content-Type & `8 KB` Streaming Body Cap:**
   - Media type before `;` (`content-type.split(';', 1)[0]?.trim().toLowerCase()`) MUST equal `'application/x-www-form-urlencoded'` (allows optional `; charset=utf-8`). Otherwise cancel `request.body` and return `400 invalid_request`.
   - If `Content-Length` is a base-10 integer `> 8192` (`TOKEN_MAX_PAYLOAD_BYTES`), cancel `request.body` and return `413 invalid_request`.
   - Stream `request.body.getReader()` up to `8192` bytes; on overflow cancel reader and return `413 invalid_request`.
   - Decode via `new TextDecoder('utf-8', { fatal: true }).decode(bytes)` (invalid UTF-8 -> `400 invalid_request`), parse via `new URLSearchParams(bodyText)`, and reject any duplicate form key (`params.getAll(key).length > 1` -> `400 invalid_request`).
3. **Client Identification (Form `client_id` OR HTTP Basic `Authorization`):**
   - Reject dual/mismatched authentication (`Authorization` header present AND `params.has('client_id')` or `params.has('client_secret')`) with `400 invalid_request`.
   - If `Authorization` header is present:
     - Must match `^Basic\s+([A-Za-z0-9+/=]+)$` (case-insensitive `Basic` scheme); decode Base64 via pure Web Standards (`atob` + `Uint8Array` + fatal UTF-8 `TextDecoder`, zero `Buffer`), split on first `:`, and `decodeURIComponent` both halves. Malformed header/encoding -> `400 invalid_request`.
     - If Basic secret is non-empty -> `400 invalid_client` (`Public PKCE clients must not supply client_secret`).
     - If Basic `client_id` is empty -> `400 invalid_client`.
   - Else (form body):
     - If `params.has('client_secret')` -> `400 invalid_client` (`Public PKCE clients must not supply client_secret`).
     - Require non-empty `client_id` (`<= 2048` chars, no whitespace/control chars) -> else `400 invalid_request`.
4. **Grant Type & Syntactic Parameter Validation:**
   - `grant_type` missing -> `400 invalid_request`; `grant_type !== 'authorization_code'` -> `400 unsupported_grant_type`.
   - `code`: required non-empty string (`<= 512` chars, no whitespace/control chars) -> else `400 invalid_request`.
   - `redirect_uri`: required non-empty string (`<= 2048` chars, no whitespace/control chars, no `#`) -> else `400 invalid_request`.
   - `code_verifier`: required string passing `isValidCodeVerifier(codeVerifier)` -> else `400 invalid_request`.
5. **Atomic Single-Use Code Consumption (BEFORE Binding Checks):**
   - Compute `nowMs = now()`, `nowIso = new Date(nowMs).toISOString()`, and `codeHash = await hashOpaqueToken(code)`.
   - Call `const consumed = await storage.consumeAuthCode(codeHash, nowIso)` **before** checking `clientId`, `redirectUri`, `codeChallenge`, or `resource` so any mismatch immediately burns the code against brute-force and replay attacks.
   - If `consumed === null` -> `400 invalid_grant` (`Authorization code is invalid, expired, or already used`).
6. **Binding Verification on `consumed`:**
   - `consumed.clientId === clientId` -> else `400 invalid_grant`.
   - `consumed.redirectUri === redirectUri` -> else `400 invalid_grant`.
   - `consumed.codeChallengeMethod === 'S256'` -> else `400 invalid_grant`.
   - `await verifyCodeChallengeS256(codeVerifier, consumed.codeChallenge)` -> else `400 invalid_grant`.
   - If `params.has('resource')`: resolve `const target = resolveResourcePluginSlug(params.get('resource'), normalizedBaseUrl)` (do not fall back to `defaultPluginSlug` when `resource` is explicitly sent as empty); on error or `target.pluginSlug !== consumed.pluginSlug` -> `400 invalid_target`.
7. **Token Issuance & Activity Touch:**
   - Generate `rawAccessToken = (generateAccessToken ?? (() => generateOpaqueToken(32)))()` and `tokenHash = await hashOpaqueToken(rawAccessToken)`.
   - Compute `expiresAt = new Date(nowMs + accessTokenTtlSeconds * 1000).toISOString()`.
   - Persist ONLY `tokenHash` via `await storage.issueAccessToken({ tokenHash, userId: consumed.userId, clientId: consumed.clientId, pluginSlug: consumed.pluginSlug, scope: consumed.scope, expiresAt, createdAt: nowIso })` (which atomically revokes prior active tokens for `(consumed.userId, consumed.clientId)`).
   - Touch user activity via `await storage.touchUserActivity(consumed.userId, nowIso)`.
   - Return `200 OK` JSON (`Cache-Control: no-store`, `Pragma: no-cache`):
     ```json
     {
       "access_token": "<rawAccessToken>",
       "token_type": "Bearer",
       "expires_in": 3600
     }
     ```
     including `"scope": consumed.scope` iff `consumed.scope.length > 0`.

---

## 7. Security Invariants, Error Matrix, Gateway Wiring & Verification Plan

### 7.1 Zero-Leakage Error Matrix

All error descriptions are fixed sanitized strings. Responses MUST NEVER echo `code`, `code_verifier`, `access_token`, `codeHash`, `tokenHash`, `userId`, SQL diagnostics, or CIMD internal errors.

| Endpoint | Condition | HTTP | `error` | Delivery |
| :--- | :--- | :--- | :--- | :--- |
| Both | Missing `appBaseUrl` or `storage` | `503` | `server_misconfigured` | JSON (`no-store`) |
| `GET /oauth/authorize` | Phase 1: duplicate/missing `client_id` or `redirect_uri` | `400` | `invalid_request` | JSON (`no-store`) |
| `GET /oauth/authorize` | Phase 1: unknown/SSRF/invalid `client_id` or non-DCR row | `400` | `invalid_client` | JSON (`no-store`) |
| `GET /oauth/authorize` | Phase 1: unregistered/disallowed `redirect_uri` | `400` | `invalid_redirect_uri` | JSON (`no-store`) |
| `GET /oauth/authorize` | Phase 1: unexpected client-resolver error | `500` | `server_error` | JSON (`no-store`) |
| `GET /oauth/authorize` | Phase 2: duplicate param, bad `state`, missing `response_type`/`code_challenge`, `code_challenge_method=plain`/omitted, omitted `resource` without default | `302` | `invalid_request` | Redirect (`no-store`) |
| `GET /oauth/authorize` | Phase 2: `response_type !== 'code'` | `302` | `unsupported_response_type` | Redirect (`no-store`) |
| `GET /oauth/authorize` | Phase 2: invalid/cross-origin/bad-slug `resource` | `302` | `invalid_target` | Redirect (`no-store`) |
| `GET /oauth/authorize` | Phase 2: invalid `scope` syntax or outside `scopesSupported` | `302` | `invalid_scope` | Redirect (`no-store`) |
| `GET /oauth/authorize` | Phase 2: `authorizeHandler` unconfigured (fail-closed default) | `302` | `access_denied` | Redirect (`no-store`) |
| `GET /oauth/authorize` | Phase 2: `authorizeHandler` or `saveAuthCode` failure | `302` | `server_error` | Redirect (`no-store`) |
| `POST /oauth/token` | Non-form Content-Type, bad UTF-8, duplicate param, dual auth, malformed Basic, missing `grant_type`/`code`/`redirect_uri`/`code_verifier`, invalid `code_verifier` | `400` | `invalid_request` | JSON (`no-store`, `Pragma: no-cache`) |
| `POST /oauth/token` | Payload `Content-Length` or streamed body `> 8192` bytes | `413` | `invalid_request` | JSON (`no-store`, `Pragma: no-cache`) |
| `POST /oauth/token` | `client_secret` in form body or non-empty Basic secret | `400` | `invalid_client` | JSON (`no-store`, `Pragma: no-cache`) |
| `POST /oauth/token` | `grant_type !== 'authorization_code'` | `400` | `unsupported_grant_type` | JSON (`no-store`, `Pragma: no-cache`) |
| `POST /oauth/token` | Missing/expired/reused `code`, wrong `client_id`, wrong `redirect_uri`, or failed PKCE `S256` | `400` | `invalid_grant` | JSON (`no-store`, `Pragma: no-cache`) |
| `POST /oauth/token` | Invalid `resource` or `resource` slug mismatch vs `consumed.pluginSlug` | `400` | `invalid_target` | JSON (`no-store`, `Pragma: no-cache`) |
| `POST /oauth/token` | Unexpected storage/crypto failure | `500` | `server_error` | JSON (`no-store`, `Pragma: no-cache`) |

### 7.2 `GatewayAppOptions` & Barrel Exports (`apps/mcp-gateway/src/index.ts`)

`GatewayAppOptions` adds:

```ts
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
```

Inside `createApp(options?)`, `registerOAuthHandshakeRoutes(app, ...)` is mounted using the shared `appBaseUrl`, `options?.storage`, `cimdValidator` (removing `void cimdValidator;`), `scopeOptions`, `defaultPluginSlug`, `authorizeHandler`, and `handshakeOptions`.

`apps/mcp-gateway/src/index.ts` re-exports all public symbols and types from:
- `./oauth/pkce.js`
- `./oauth/client-resolver.js`
- `./oauth/handshake.js`

### 7.3 Traceability Matrix (`docs/rules/core-invariants.md`)

| `core-invariants.md` Section | Spec Mapping (`oauth21-pkce-handshake.md`) |
| :--- | :--- |
| **§2 OAuth 2.1, Universal Client Triad & Anti-SSRF** | §2 (mandatory PKCE `S256` + constant-time check), §3 (Triad `static` / `cimd` / `dcr` precedence without SSRF fallthrough), §4 (strict `APP_BASE_URL`-anchored `resource` -> `pluginSlug`), §5–§6 (`codeHash` and `tokenHash` only in storage, atomic single-use code consumption, prior-token revocation via `issueAccessToken`). |
| **§3 Multi-Tenant Vault, Cryptography & Zero-Trust Privacy** | §4 & §6 (`(userId, clientId, pluginSlug)` isolation on auth codes and tokens; `touchUserActivity` on token exchange for 60-day inactivity tracking). |
| **§4 Secrets, Logging & Memory Hygiene** | §2.3 (`hashOpaqueToken`), §3.1 (`ClientResolutionError` without `cause`), §7.1 (zero-leakage error matrix never echoing codes, verifiers, tokens, hashes, or SQL diagnostics). |
| **§6 Isomorphic Portability & Plugin Decoupling** | §1.1, §2–§6 (pure Web Standards across `pkce.ts`, `client-resolver.ts`, `handshake.ts`, and `index.ts`; zero `node:*`, zero `process.env`, zero `Buffer`; all persistence via `IStorageDriver`). |

### 7.4 Verification & Coverage Plan (QA Step 2 & Coder Step 3)

Before implementation begins, QA authors failing tests in:
- `apps/mcp-gateway/test/pkce.test.ts`
- `apps/mcp-gateway/test/client-resolver.test.ts`
- `apps/mcp-gateway/test/handshake.test.ts`

1. **PKCE & Opaque Token Unit Matrix (`pkce.test.ts`):**
   - Validates RFC 7636 `code_verifier` boundaries (`42`/`43`/`128`/`129` chars, unreserved symbols `._~-` vs `+`/`/`/`=`), `S256` challenge regex (`43` chars), RFC 7636 Appendix B test vector for `computeCodeChallengeS256`, constant-time `verifyCodeChallengeS256` (valid, wrong verifier, invalid formats), `generateOpaqueToken` entropy/bounds (`RangeError` on `< 16` or non-integer), and `hashOpaqueToken` SHA-256 hex determinism (`RangeError` on `''`).
2. **Triad Client Resolution Matrix (`client-resolver.test.ts`):**
   - Precedence: `chatgpt` resolves as `static` (`https://chatgpt.com/aip/...`, `https://chat.openai.com/aip/...`), rejecting unregistered origins/traversal; CIMD HTTPS URL resolves via `ICimdValidator` + exact `redirect_uri` match; SSRF-blocked CIMD URL (`https://127.0.0.1/c.json`) fails with `invalid_client` and NEVER queries `storage.getOAuthClient`; DCR resolves `kind: 'dcr'` + exact `redirect_uri` match while rejecting cached `'cimd'` or `'static'` rows in `oauth_clients`.
3. **Handshake Integration with `:memory:` `SqliteStorageDriver` & Live `createNodeGatewayServer` (`handshake.test.ts`):**
   - `503 server_misconfigured` when `appBaseUrl` or `storage` is omitted.
   - `GET /oauth/authorize`: Phase 1 `400` JSON (never redirects on unverified `client_id` / `redirect_uri` / duplicates); Phase 2 `302` error redirects preserving `state` (`plain` rejected, missing `code_challenge`, `response_type !== 'code'`, bad `resource` -> `invalid_target`, bad `scope` -> `invalid_scope`, unconfigured `authorizeHandler` -> fail-closed `access_denied` redirect); full Triad authorize -> `issueAuthorizationCode` -> `POST /oauth/token` happy paths for Static (`chatgpt`), CIMD (with mocked `cimdFetch`), and DCR (`POST /oauth/register` -> authorize -> token).
   - `POST /oauth/token`: `Cache-Control: no-store` + `Pragma: no-cache` on all responses; non-form Content-Type (`400`), `> 8 KB` payload (`413`), duplicate form params (`400`), HTTP Basic `client_id:` vs non-empty secret (`400 invalid_client`) vs dual auth (`400 invalid_request`), `unsupported_grant_type`, replay/expired code (`invalid_grant`), wrong `client_id` / `redirect_uri` / `code_verifier` / `resource` burning the code atomically on first mismatch, prior-token revocation + `touchUserActivity` verification, and live end-to-end HTTP request through `createNodeGatewayServer`.
4. **Zero-Leakage, Portability & Coverage Gates:**
   - Verifies zero plaintext auth codes/tokens stored in SQLite (`oauth_auth_codes.code_hash`, `oauth_tokens.token_hash`), zero secret echoing in error responses, and static source check confirming zero `node:*`, zero `process.env`, and zero `Buffer` across `apps/mcp-gateway/src/oauth/**`, `config.ts`, and `index.ts`.
   - `npm run build && npm run gate` passes with zero ESLint/Prettier/TypeScript issues and **100% V8 statement coverage** with zero `/* v8 ignore */`.
