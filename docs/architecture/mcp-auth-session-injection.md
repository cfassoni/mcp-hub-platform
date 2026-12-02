# Architecture & Security Specification: Auth Middleware & Decrypted Session Injection (`TSK-03.3` / #42)

- **Task:** `TSK-03.3` (GitHub Issue `#42`)
- **Tier:** Complex (`AGENTS.md §0`)
- **Status:** Accepted (Approved by PO on 2026-12-02)
- **Target Workspace:** `apps/mcp-gateway` (`@mcphub/gateway`)
- **Canonical Standards & References:**
  - `AGENTS.md` (Protocol Fidelity, Isomorphic Runtime Portability, Security & Error Handling)
  - `docs/rules/core-invariants.md` §§1, 2, 3, 4, 6
  - `docs/architecture/mcp-core-contracts.md` (`IStorageDriver`, `OAuthTokenRecord`, `UserRecord`, `UserCredentialRecord`, `IMcpPlugin`, `PluginExecutionContext`, `createAesGcmCipher`, `IAesGcmCipher`, `EncryptionError`, `MasterKeyInput`)
  - `docs/architecture/streamable-http-transport.md` (`ResolveExecutionContextFn`, `StreamableHttpOptions`, `createStreamableHttpHandler`)
  - `docs/architecture/sso-session-consent.md` (AES-256-GCM vault sealing with `aad: "${userId}:${pluginSlug}"`)
  - `tsconfig.base.json` (`strict`, `noUncheckedIndexedAccess`, `noImplicitOverride`, `isolatedModules`, `verbatimModuleSyntax`, `NodeNext` ESM)
  - `eslint.config.js` (`typescript-eslint` recommended — zero `any`, zero `{}` empty object types)
  - [RFC 6750 — OAuth 2.0 Bearer Token Usage](https://datatracker.ietf.org/doc/html/rfc6750)
  - [RFC 9728 — OAuth 2.0 Protected Resource Metadata](https://datatracker.ietf.org/doc/html/rfc9728)

---

## 1. Scope & Explicit Non-Scope

### 1.1 Scope

Defines the fail-closed Bearer token authentication middleware and AES-256-GCM decrypted `PluginExecutionContext` injection layer for `/:slug/mcp` in `@mcphub/gateway`, using strictly Web Standards (`Request`, `Response`, `crypto.subtle`, `TextEncoder`/`TextDecoder`) with zero `node:*`, zero `process.env`, zero `Buffer`, and zero `/* v8 ignore */`:

1. **Auth Context Resolver (`apps/mcp-gateway/src/mcp/auth-context.ts`):**
   - `McpAuthError` carrying a pre-built, `no-store` HTTP `Response` (`401`, `403`, or `503`) without leaking internal details or secrets.
   - `createMcpExecutionContextResolver(options)` returning a `ResolveExecutionContextFn` compatible with `createStreamableHttpHandler` (`TSK-03.2`).
   - Strict fail-closed verification of `APP_BASE_URL`, `IStorageDriver`, `ENCRYPTION_MASTER_KEY`, Bearer token syntax (`extractBearerToken`), SHA-256 token hash lookup (`hashOpaqueToken` + `storage.getActiveTokenByHash`), cross-plugin tenant binding (`tokenRecord.pluginSlug === slug`), user existence (`storage.getUserById`), `last_activity_at` sliding update (`storage.touchUserActivity`), and AES-256-GCM credential decryption (`cipher.decryptJson` with `{ aad: "${userId}:${slug}" }`).
   - Scoped `PluginExecutionContext.updateCredentials(next)` re-sealing refreshed upstream credentials via `cipher.encryptJson` with `{ aad: "${userId}:${slug}" }` and `storage.upsertUserCredential`.
2. **Streamable HTTP Error Boundary (`apps/mcp-gateway/src/mcp/streamable-http.ts`):**
   - Catches `McpAuthError` thrown by `resolveExecutionContext(dispatchCtx)` and returns `err.response` directly, while rethrowing unexpected errors to `registerMcpSlugRouter`'s `500 server_error` boundary.
3. **Gateway Wiring & Barrel Exports (`apps/mcp-gateway/src/index.ts`):**
   - Auto-wires `createMcpExecutionContextResolver` into `createStreamableHttpHandler` inside `createApp` when `streamableHttp` is enabled, `resolveExecutionContext` is omitted, and `storage` + `encryptionMasterKey` + `appBaseUrl` are configured.
   - Preserves `TSK-03.1`'s `501 not_implemented` default when neither `mcpDispatch` nor `streamableHttp` nor `resolveExecutionContext` is configured, and preserves explicit `options.resolveExecutionContext` overrides.
   - Re-exports `McpAuthError`, `createMcpExecutionContextResolver`, and `McpAuthContextOptions` from `apps/mcp-gateway/src/index.ts`.

### 1.2 Explicit Non-Scope

- OAuth 2.1 `/oauth/authorize` and `/oauth/token` endpoints (`TSK-02.6`).
- SSO `mcphub_session` cookie management, 1-click consent, and upstream login UI (`TSK-02.7`).
- Streamable HTTP JSON-RPC 2.0 / SSE wire framing and `McpSessionStore` (`TSK-03.2`).
- Concrete `fiainvest` upstream HTTP client and transparent `401` refresh logic (`Epic 04`).
- Scheduled 60-day user inactivity purge worker (`TSK-06.1`).
- Modifications to `packages/mcp-core` contracts (`IStorageDriver`, `IMcpPlugin`, `PluginExecutionContext`).
- Third-party runtime dependencies (`apps/mcp-gateway/package.json` adds zero runtime dependencies).

---

## 2. Public Types & Error Boundary (`apps/mcp-gateway/src/mcp/auth-context.ts`)

`apps/mcp-gateway/src/mcp/auth-context.ts` MUST be 100% pure Web Standards (zero `node:*`, zero `process.env`, zero `Buffer`).

```ts
import type { IStorageDriver, MasterKeyInput, PluginExecutionContext } from '@mcphub/core';
import type { ResolveExecutionContextFn } from './streamable-http.js';

/** Machine-readable error codes surfaced by {@link McpAuthError}. */
export type McpAuthErrorCode =
  | 'server_misconfigured'
  | 'invalid_token'
  | 'forbidden';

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

  constructor(code: McpAuthErrorCode, status: 401 | 403 | 503, response: Response, message: string) {
    super(message);
    this.code = code;
    this.status = status;
    this.response = response;
  }
}

export function createMcpExecutionContextResolver(
  options: McpAuthContextOptions,
): ResolveExecutionContextFn;
```

---

## 3. Fail-Closed Authentication & Decryption Contract

Every invocation of `resolveExecutionContext({ request, plugin, slug })` MUST execute the following checks in strict fail-closed order before returning `PluginExecutionContext`:

### 3.1 Step-by-Step Verification Order

1. **Authoritative Origin Validation (`APP_BASE_URL`):**
   - Validate `options.appBaseUrl` via `parseAppBaseUrl(options.appBaseUrl)` (from `../config.js`).
   - If missing or invalid, throw `McpAuthError('server_misconfigured', 503, response, 'APP_BASE_URL is not configured')` where `response` is `503 Service Unavailable` (`Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store`, body `{ error: 'server_misconfigured', error_description: 'APP_BASE_URL is not configured' }`).
2. **Storage & Master Key Validation:**
   - Verify `options.storage !== undefined` and `options.encryptionMasterKey !== undefined`.
   - Compile `IAesGcmCipher` via `createAesGcmCipher({ masterKey: options.encryptionMasterKey })` from `@mcphub/core`.
   - If `storage` is missing, `encryptionMasterKey` is missing, or `createAesGcmCipher` throws (`EncryptionError` / `RangeError`), throw `McpAuthError('server_misconfigured', 503, response, 'Auth storage or encryption key is not configured')` with `503 Service Unavailable` (`Cache-Control: no-store`, `{ error: 'server_misconfigured', error_description: 'Auth storage or encryption key is not configured' }`).
   - **Zero Secret Leakage:** Never echo `encryptionMasterKey` or `EncryptionError` details in the response body or `McpAuthError.message`.
3. **Bearer Token Extraction:**
   - Extract `rawToken = extractBearerToken(request.headers.get('authorization') ?? undefined)` (from `../oauth/challenge.js`).
   - If `rawToken === null`, throw `McpAuthError('invalid_token', 401, response, 'Missing or malformed Bearer token')` using `createUnauthorizedResponse(normalizedBaseUrl, { ...scopeOptions, error: 'invalid_token', errorDescription: 'Missing or malformed Bearer token' })`.
4. **SHA-256 Token Lookup & Expiry / Revocation Check:**
   - Compute `nowIso = new Date(now()).toISOString()` and `tokenHash = await hashOpaqueToken(rawToken)` (from `../oauth/pkce.js`).
   - Query `const tokenRecord = await storage.getActiveTokenByHash(tokenHash, nowIso)`.
   - If `tokenRecord === null` (unknown, revoked, or expired), throw `McpAuthError('invalid_token', 401, response, 'Access token is invalid, expired, or revoked')` using `createUnauthorizedResponse(normalizedBaseUrl, { ...scopeOptions, error: 'invalid_token', errorDescription: 'Access token is invalid, expired, or revoked' })`.
5. **Cross-Plugin / Tenant Slug Binding:**
   - Verify `tokenRecord.pluginSlug === slug`.
   - If `tokenRecord.pluginSlug !== slug`, throw `McpAuthError('forbidden', 403, response, 'Token is not authorized for this plugin')` where `response` is `403 Forbidden` (`Content-Type: application/json; charset=utf-8`, `Cache-Control: no-store`, body `{ error: 'forbidden', error_description: 'Token is not authorized for this plugin' }`).
   - **Invariant:** An access token minted for `pluginA` MUST NEVER access `/:pluginB/mcp`, even for the same `userId`.
6. **User Existence & `last_activity_at` Update (60-Day Inactivity Support):**
   - Query `const user = await storage.getUserById(tokenRecord.userId)`.
   - If `user === null` (e.g., user deleted by 60-day inactivity purge), throw `McpAuthError('invalid_token', 401, response, 'User account is no longer active')` using `createUnauthorizedResponse(...)`.
   - Call `await storage.touchUserActivity(tokenRecord.userId, nowIso)` to slide `users.last_activity_at`.
7. **AES-256-GCM Credential Decryption & `PluginExecutionContext` Construction:**
   - Read `const authRequirements = plugin.getAuthRequirements()`.
   - Fetch `const credentialRecord = await storage.getUserCredential(tokenRecord.userId, slug)`.
   - Construct `aad = "${tokenRecord.userId}:${slug}"`.
   - **When `credentialRecord === null`:**
     - If `authRequirements.authType === 'none'`: `credentials = null`.
     - If `authRequirements.authType !== 'none'`: throw `McpAuthError('invalid_token', 401, response, 'Upstream credentials are not configured')` using `createUnauthorizedResponse(normalizedBaseUrl, { ...scopeOptions, error: 'invalid_token', errorDescription: 'Upstream credentials are not configured' })`.
   - **When `credentialRecord !== null`:**
     - Decrypt `const decrypted = await cipher.decryptJson(credentialRecord.encryptedPayload, { aad })`.
     - Validate `decrypted` is a non-null plain object (`typeof decrypted === 'object' && decrypted !== null && !Array.isArray(decrypted)`).
     - If `decryptJson` throws (`EncryptionError`) or returns a non-object, throw `McpAuthError('invalid_token', 401, response, 'Stored upstream credentials could not be decrypted')` using `createUnauthorizedResponse(...)` without leaking ciphertext, IV, auth tag, AAD, or key material.
   - **Scoped `updateCredentials(next)` Re-Sealing:**
     - Validates `next` is a non-null plain object (`typeof next === 'object' && next !== null && !Array.isArray(next)`), throwing `RangeError('Updated credentials must be a plain object')` otherwise.
     - Encrypts `const encryptedPayload = await cipher.encryptJson(next, { aad })`.
     - Persists via `await storage.upsertUserCredential({ userId: tokenRecord.userId, pluginSlug: slug, encryptedPayload, nowIso: new Date(now()).toISOString() })`.
   - Returns:
     ```ts
     {
       userId: tokenRecord.userId,
       pluginSlug: slug,
       credentials,
       updateCredentials,
       signal: request.signal,
     }
     ```

### 3.2 `WWW-Authenticate` & `Cache-Control` Invariants

- Every `401 Unauthorized` response produced by `createMcpExecutionContextResolver` MUST use `createUnauthorizedResponse` so it carries:
  - `WWW-Authenticate: Bearer resource_metadata="https://<APP_BASE_URL>/.well-known/oauth-protected-resource", ...`
  - `Cache-Control: no-store`
  - `Content-Type: application/json; charset=utf-8`
- Every `403` and `503` response MUST include `Cache-Control: no-store` and `Content-Type: application/json; charset=utf-8`.

---

## 4. Streamable HTTP & Gateway Integration

### 4.1 `apps/mcp-gateway/src/mcp/streamable-http.ts`

In `createStreamableHttpHandler`, wrap `resolveExecutionContext(dispatchCtx)`:

```ts
let execCtx: PluginExecutionContext;
try {
  execCtx = await resolveExecutionContext(dispatchCtx);
} catch (error) {
  if (error instanceof McpAuthError) {
    return error.response;
  }
  throw error;
}
```

This keeps `ResolveExecutionContextFn` (`Promise<PluginExecutionContext> | PluginExecutionContext`) 100% backward-compatible with `TSK-03.2` while allowing `createMcpExecutionContextResolver` to short-circuit cleanly with `401`, `403`, or `503` HTTP responses.

### 4.2 `apps/mcp-gateway/src/index.ts`

1. In `createApp(options)`:
   - Determine whether Streamable HTTP is active:
     `const streamableHttpEnabled = (options?.streamableHttp !== undefined && options.streamableHttp !== false) || options?.resolveExecutionContext !== undefined;`
   - Compute `resolvedExecutionContext`:
     - If `options?.resolveExecutionContext !== undefined`, use `options.resolveExecutionContext`.
     - Else if `streamableHttpEnabled && options?.storage !== undefined && encryptionMasterKey !== undefined && appBaseUrl !== undefined`, create `createMcpExecutionContextResolver({ appBaseUrl, storage: options.storage, encryptionMasterKey, ...scopeOptions })`.
     - Else `undefined`.
   - Pass `resolvedExecutionContext` into `createStreamableHttpHandler(...)` when building `dispatch`.
   - Preserve `TSK-03.1`'s `501 not_implemented` fallback when `mcpDispatch` is omitted and `streamableHttpEnabled` is `false`.
2. Re-export `McpAuthError`, `createMcpExecutionContextResolver`, `type McpAuthContextOptions`, and `type McpAuthErrorCode` from `apps/mcp-gateway/src/index.ts`.

---

## 5. Security & Verification Criteria

1. **Zero Node-Only APIs:** `apps/mcp-gateway/src/mcp/auth-context.ts` MUST contain zero `node:*` imports, zero `process.env`, zero `Buffer`, and zero `/* v8 ignore */`.
2. **Test Suite (`apps/mcp-gateway/test/auth-context.test.ts`):**
   - Missing/invalid `appBaseUrl`, missing `storage`, and missing/invalid `encryptionMasterKey` -> `503 server_misconfigured` (`no-store`).
   - Missing/malformed Bearer token -> `401 invalid_token` with `WWW-Authenticate` (`APP_BASE_URL`).
   - Unknown, expired, or revoked Bearer token -> `401 invalid_token` with `WWW-Authenticate`.
   - Cross-plugin token (`token.pluginSlug === 'plugin-a'` calling `/plugin-b/mcp`) -> `403 forbidden` (`no-store`).
   - Missing/purged user (`getUserById` returns `null`) -> `401 invalid_token`.
   - Valid token updates `users.last_activity_at` via `touchUserActivity`.
   - Missing credential for `authType !== 'none'` -> `401 invalid_token`; missing credential for `authType === 'none'` -> `credentials: null`.
   - Corrupted/wrong-AAD/wrong-key encrypted payload -> `401 invalid_token` without leaking ciphertext/keys.
   - Valid encrypted credential -> decrypted into `PluginExecutionContext.credentials`, and `updateCredentials(next)` re-seals with `aad: "${userId}:${slug}"` and persists to `storage`.
   - End-to-end `createApp` integration test with `streamableHttp: true`, `storage`, `encryptionMasterKey`, `appBaseUrl`, and an `IMcpPlugin` verifying `initialize` -> `tools/call` -> `updateCredentials` persistence across requests.
3. **Quality Gate:** `npm run build`, `npm run gate` (100% V8 statement coverage, zero `/* v8 ignore */`), and `npm audit --audit-level=high` pass with exit code `0`.
