# Architecture & Security Specification: SSO Session Management & 1-Click Consent (`TSK-02.7` / #32)

- **Task:** `TSK-02.7` (GitHub Issue `#32`)
- **Tier:** Complex (`AGENTS.md §0`)
- **Status:** Accepted (Approved by PO on 2026-12-02)
- **Target Workspace:** `apps/mcp-gateway` (`@mcphub/gateway`)
- **Canonical Standards & References:**
  - `AGENTS.md` (Protocol Fidelity, User-Facing Surface Exception `pt-BR`, Isomorphic Runtime Portability, Security & Error Handling)
  - `docs/rules/core-invariants.md` §§2, 3, 4, 6
  - `docs/architecture/oauth21-pkce-handshake.md` (`OAuthAuthorizeHandler`, `OAuthAuthorizeHandlerContext`, `ValidatedAuthorizeRequest`, `issueAuthorizationCode`, `buildAuthorizeErrorRedirect`, `resolveResourcePluginSlug`, `generateOpaqueToken`, `hashOpaqueToken`)
  - `docs/architecture/mcp-core-contracts.md` (`IStorageDriver`, `UserRecord`, `UserCredentialRecord`, `WebSessionRecord`, `PluginLoginPrompt`, `PluginLoginField`, `UpstreamValidationResult`, `createAesGcmCipher`, `IAesGcmCipher`, `EncryptionError`)
  - `tsconfig.base.json` (`strict`, `noUncheckedIndexedAccess`, `noImplicitOverride`, `isolatedModules`, `verbatimModuleSyntax`, `NodeNext` ESM)
  - `eslint.config.js` (`typescript-eslint` recommended — zero `any`, zero `{}` empty object types)
  - [OAuth 2.1 (`draft-ietf-oauth-v2-1`)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1)
  - [RFC 6265bis](https://datatracker.ietf.org/doc/html/draft-ietf-httpbis-rfc6265bis) (HTTP State Management Mechanism — Host-Only Cookies, `HttpOnly`, `Secure`, `SameSite=Lax`)
  - [OWASP Cross-Site Request Forgery Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html)

---

## 1. Scope & Explicit Non-Scope

### 1.1 Scope

Defines the interactive OAuth 2.1 SSO session, 1-click consent, upstream credential onboarding, and account-switching flows for `@mcphub/gateway`, plugging into the `OAuthAuthorizeHandler` seam introduced in `TSK-02.6` (`apps/mcp-gateway/src/oauth/handshake.ts`) using strictly Web Standards (`Request`, `Response`, `crypto.subtle`, `crypto.getRandomValues`, `TextEncoder`/`TextDecoder`, `URL`, `URLSearchParams`) with zero `node:*`, zero `process.env`, zero `Buffer`, and zero `/* v8 ignore */`:

1. **SSO Session & CSRF Primitives (`apps/mcp-gateway/src/oauth/sso-session.ts`):**
   - Host-only `mcphub_session` cookie parsing (`extractSessionCookie`), issuance (`formatSessionCookie` from `../config.js`), and clearing (`formatClearSessionCookie`).
   - `WebSessionRecord` lifecycle backed by `IStorageDriver` (`createWebSession`, `getActiveWebSessionByHash`, `deleteWebSessionByHash`, `getUserById`, `touchUserActivity`), storing only SHA-256 `cookieHash` digests.
   - Double-submit CSRF token generation, cookie formatting (`mcphub_csrf`), extraction, and constant-time verification.
2. **Portal Consent & Upstream Login UI (`apps/mcp-gateway/src/oauth/consent-ui.ts`):**
   - Strict HTML escaping (`escapeHtml`) for all interpolated values and mandatory security headers (`Cache-Control: no-store`, `Pragma: no-cache`, `X-Frame-Options: DENY`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`).
   - Self-contained `pt-BR` HTML views (`AGENTS.md` User-Facing Surface Exception):
     - **1-Click Consent View:** Displays authenticated user email, OAuth client name/ID, target `pluginSlug`, requested scopes, `[Autorizar Acesso]` (`allow`), `[Negar]` (`deny`), and `[Trocar de Conta]` (`switch`).
     - **Upstream Login View:** Renders `PluginLoginPrompt` fields from `@mcphub/core` (or a default email/password prompt when no plugin descriptor is registered) with optional sanitized error banner, submitting to `POST /oauth/authorize/login`.
3. **Interactive Consent & Login Routes (`apps/mcp-gateway/src/oauth/consent-routes.ts`):**
   - `createSsoAuthorizeHandler` implementing `OAuthAuthorizeHandler` for `GET /oauth/authorize`.
   - `registerSsoConsentRoutes` mounting `POST /oauth/authorize/consent`, `POST /oauth/authorize/login`, and `POST /oauth/authorize/switch`.
   - Full OAuth 2.1 Phase 1 & Phase 2 parameter re-validation on every `POST` request so form tampering cannot bypass client/redirect/PKCE/resource checks.
   - Upstream credential validation via injectable `UpstreamLoginVerifier` (or `IMcpPlugin.getAuthRequirements().validateUpstream`), AES-256-GCM sealing via `createAesGcmCipher` (`@mcphub/core`) with `ENCRYPTION_MASTER_KEY`, user/credential upsert, and `mcphub_session` issuance.
4. **Gateway Wiring & Barrel Exports (`apps/mcp-gateway/src/index.ts`):**
   - Extends `GatewayAppOptions` with `encryptionMasterKey`, `sessionTtlDays`, `loginVerifier`, `pluginCatalog` / `resolvePluginAuth`, and `ssoOptions`.
   - Wires `createSsoAuthorizeHandler` and `registerSsoConsentRoutes` in `createApp` when `encryptionMasterKey` (or `config.encryptionMasterKey`) and `storage` are available, while preserving explicit `options.authorizeHandler` overrides.
   - Re-exports public symbols and types from `sso-session.ts`, `consent-ui.ts`, and `consent-routes.ts`.

### 1.2 Explicit Non-Scope

- Full Next.js / Tailwind CSS landing page and plugin catalog portal (`apps/hub-web`, `TSK-05.1`–`TSK-05.3`).
- Cross-driver token auto-rotation policy verification (`TSK-02.8`).
- `/:slug/mcp` Bearer token verification, credential decryption, and Streamable HTTP plugin dispatch (`TSK-03.1`–`TSK-03.3`).
- Concrete `fiainvest` upstream HTTP client implementation (`TSK-04.1`).
- Schema or interface changes to `IStorageDriver` (`packages/mcp-core/src/contracts/storage.ts`) or `IMcpPlugin` (`packages/mcp-core/src/contracts/plugin.ts`).
- Third-party runtime dependencies (`apps/mcp-gateway/package.json` adds zero new dependencies).

---

## 2. `mcphub_session` Cookie & `WebSessionRecord` Lifecycle (`apps/mcp-gateway/src/oauth/sso-session.ts`)

`apps/mcp-gateway/src/oauth/sso-session.ts` MUST be 100% pure Web Standards (zero `node:*`, zero `process.env`, zero `Buffer`).

### 2.1 Constants & Cookie Attributes

| Constant | Value | Purpose |
| :--- | :--- | :--- |
| `MCPHUB_SESSION_COOKIE_NAME` | `'mcphub_session'` | Imported from `../config.js`. |
| `MCPHUB_CSRF_COOKIE_NAME` | `'mcphub_csrf'` | Double-submit CSRF cookie name. |
| `MIN_SESSION_TTL_DAYS` | `30` | Minimum allowed SSO session TTL (`core-invariants.md §2`). |
| `MAX_SESSION_TTL_DAYS` | `60` | Maximum allowed SSO session TTL (`core-invariants.md §2`). |
| `DEFAULT_SESSION_TTL_DAYS` | `30` | Default SSO session TTL (`2_592_000` seconds). |
| `CSRF_COOKIE_TTL_SECONDS` | `900` | 15-minute TTL for interactive form CSRF cookie. |
| `MAX_COOKIE_HEADER_LENGTH` | `4096` | Upper bound on incoming `Cookie` header length inspected. |

**Cookie Formatting Invariants:**
1. **`mcphub_session` Issuance:** Uses `formatSessionCookie(rawSessionToken, maxAgeSeconds)` from `../config.js`:
   - `mcphub_session=<rawSessionToken>; Path=/; Max-Age=<maxAgeSeconds>; HttpOnly; Secure; SameSite=Lax`
   - Explicitly omits `Domain` so the cookie is strictly **host-only**, isolating staging and friendly-user production subdomains (`core-invariants.md §2`).
2. **`mcphub_session` Clearing:** Because `formatSessionCookie('', 0)` throws `RangeError` on empty values (`apps/mcp-gateway/src/config.ts`), `sso-session.ts` exports `formatClearSessionCookie()`:
   - Returns `${MCPHUB_SESSION_COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax`.
3. **TTL Validation:** `resolveSessionTtlSeconds(sessionTtlDays = DEFAULT_SESSION_TTL_DAYS)` validates `Number.isSafeInteger(sessionTtlDays) && sessionTtlDays >= MIN_SESSION_TTL_DAYS && sessionTtlDays <= MAX_SESSION_TTL_DAYS`; throws `RangeError` otherwise, returning `sessionTtlDays * 86_400`.

### 2.2 Public Types & Primitives

```ts
import type { IStorageDriver, UserRecord, WebSessionRecord } from '@mcphub/core';

export interface ResolvedSsoSession {
  readonly session: WebSessionRecord;
  readonly user: UserRecord;
  readonly cookieHash: string;
}

export interface CreateSsoSessionInput {
  readonly storage: IStorageDriver;
  readonly userId: string;
  readonly sessionTtlDays?: number;
  readonly now?: () => number;
  readonly generateToken?: () => string;
}

export interface CreatedSsoSession {
  readonly session: WebSessionRecord;
  readonly setCookieHeader: string;
}

export function resolveSessionTtlSeconds(sessionTtlDays?: number): number;
export function formatClearSessionCookie(): string;
export function extractCookieValue(cookieHeader: string | null, cookieName: string): string | null;
export function extractSessionCookie(cookieHeader: string | null): string | null;

export function resolveSsoSession(
  request: Request,
  storage: IStorageDriver,
  now?: () => number,
): Promise<ResolvedSsoSession | null>;

export function createSsoSession(input: CreateSsoSessionInput): Promise<CreatedSsoSession>;

export function revokeSsoSession(request: Request, storage: IStorageDriver): Promise<string>;

export function formatCsrfCookie(csrfToken: string, maxAgeSeconds?: number): string;
export function formatClearCsrfCookie(): string;
export function verifyCsrfTokens(cookieToken: string | null, formToken: string | null): boolean;
```

### 2.3 Behavioral & Security Invariants (`2.3`)

1. **`extractCookieValue(cookieHeader, cookieName)` & `extractSessionCookie(cookieHeader)`:**
   - Returns `null` if `cookieHeader === null`, empty, or `cookieHeader.length > MAX_COOKIE_HEADER_LENGTH`.
   - Splits on `;`, trims each `name=value` pair, splits on the first `=`, and matches `name === cookieName`.
   - Rejects values that are empty, `> 512` chars, or contain whitespace, `;`, `,`, or ASCII control characters (`\u0000-\u001f`, `\u007f`).
   - If duplicate cookies with the same `cookieName` appear in the header, returns `null` (fail-closed against cookie-jar/path-confusion injection).
2. **`resolveSsoSession(request, storage, now = Date.now)`:**
   - Extracts `rawCookie = extractSessionCookie(request.headers.get('cookie'))`. If `null`, returns `null`.
   - Computes `cookieHash = await hashOpaqueToken(rawCookie)`.
   - Queries `const session = await storage.getActiveWebSessionByHash(cookieHash, nowIso)`. If `null`, returns `null`.
   - Resolves `const user = await storage.getUserById(session.userId)`.
   - **Fail-Closed Purged/Missing User Guard:** If `user === null` (e.g., user was deleted by 60-day inactivity purge or cascade), calls `await storage.deleteWebSessionByHash(cookieHash)` and returns `null`.
   - Otherwise calls `await storage.touchUserActivity(user.id, nowIso)` and returns `{ session, user, cookieHash }`.
3. **`createSsoSession(input)`:**
   - Validates non-empty `input.userId` and `ttlSeconds = resolveSessionTtlSeconds(input.sessionTtlDays)`.
   - Generates `rawToken = (input.generateToken ?? (() => generateOpaqueToken(32)))()` (256-bit CSPRNG) and `cookieHash = await hashOpaqueToken(rawToken)`.
   - Persists ONLY `cookieHash` via `storage.createWebSession({ cookieHash, userId: input.userId, expiresAt, createdAt })`.
   - Formats `setCookieHeader = formatSessionCookie(rawToken, ttlSeconds)` and returns `{ session, setCookieHeader }`.
4. **`revokeSsoSession(request, storage)`:**
   - Extracts `rawCookie = extractSessionCookie(request.headers.get('cookie'))`.
   - If non-null, computes `cookieHash = await hashOpaqueToken(rawCookie)` and calls `await storage.deleteWebSessionByHash(cookieHash)`.
   - Always returns `formatClearSessionCookie()` so the caller clears `mcphub_session` in the browser regardless of whether a DB row existed.
5. **CSRF Double-Submit Protection (`formatCsrfCookie`, `verifyCsrfTokens`):**
   - `formatCsrfCookie(csrfToken, maxAgeSeconds = CSRF_COOKIE_TTL_SECONDS)` validates token syntax (non-empty, `>= 32` chars, no delimiters/control chars) and emits `${MCPHUB_CSRF_COOKIE_NAME}=${csrfToken}; Path=/; Max-Age=${maxAgeSeconds}; HttpOnly; Secure; SameSite=Lax`.
   - `verifyCsrfTokens(cookieToken, formToken)` requires both non-null, `cookieToken.length >= 32`, `cookieToken.length <= 256`, `cookieToken.length === formToken.length`, and compares every character in **constant time** (`diff |= cookieToken.charCodeAt(i) ^ formToken.charCodeAt(i)`), returning `diff === 0`.

---

## 3. Interactive `GET /oauth/authorize` Flow (1-Click Consent vs Upstream Login)

`createSsoAuthorizeHandler` plugs directly into `OAuthAuthorizeHandler` (`apps/mcp-gateway/src/oauth/handshake.ts`):

```text
GET /oauth/authorize?...
  │
  ▼ (TSK-02.6 handshake.ts: Phase 1 Client/Redirect + Phase 2 PKCE/Resource/Scope)
ValidatedAuthorizeRequest
  │
  ▼ createSsoAuthorizeHandler(context)
resolveSsoSession(request, storage, now)
  │
  ├── null (No active mcphub_session)
  │     └──► Case B: Render Upstream Login HTML (pt-BR) + Set-Cookie: mcphub_csrf
  │
  └── { user, session } (Active mcphub_session)
        └──► storage.getUserCredential(user.id, authorizeRequest.pluginSlug)
               │
               ├── null (No stored credential for this pluginSlug)
               │     └──► Case B: Render Upstream Login HTML (pt-BR) + Set-Cookie: mcphub_csrf
               │
               └── UserCredentialRecord exists
                     └──► Case A: Render 1-Click Consent HTML (pt-BR) + Set-Cookie: mcphub_csrf
```

### 3.1 Case A — 1-Click Consent View (`renderConsentPage`)

When an active `mcphub_session` resolves to a valid `UserRecord` AND `storage.getUserCredential(user.id, authorizeRequest.pluginSlug)` returns a record:
- Generates a fresh `csrfToken = generateOpaqueToken(32)`.
- Renders `HTTP 200 OK` (`Content-Type: text/html; charset=utf-8`) with `Set-Cookie: mcphub_csrf=...` and full security headers (§4.1).
- User-facing copy is in `pt-BR` (`AGENTS.md` Core Protocol User-Facing Surface Exception):
  - Displays authenticated `user.email` (escaped), client display name (`client.clientName ?? client.clientId`, escaped), target connector `pluginSlug` (escaped), and requested `scope` badges (or default access summary if `scope === ''`).
  - **Primary Form (`POST /oauth/authorize/consent`):** Hidden inputs for `csrf_token` and all validated OAuth parameters (`client_id`, `redirect_uri`, `response_type`, `code_challenge`, `code_challenge_method`, `resource`, `scope`, `state`), with:
    - `<button type="submit" name="decision" value="allow">Autorizar Acesso</button>`
    - `<button type="submit" name="decision" value="deny">Negar</button>`
  - **Account Switch Form (`POST /oauth/authorize/switch`):** Hidden inputs for `csrf_token` and all validated OAuth parameters, with:
    - `<button type="submit">Trocar de Conta</button>`

### 3.2 Case B — Upstream Login View (`renderLoginPage`)

When there is NO active `mcphub_session` OR `storage.getUserCredential(user.id, authorizeRequest.pluginSlug)` is `null`:
- Generates a fresh `csrfToken = generateOpaqueToken(32)`.
- Resolves `PluginLoginPrompt` for `authorizeRequest.pluginSlug` from injectable `resolvePluginAuth(pluginSlug)` (or falls back to `DEFAULT_LOGIN_PROMPT` with `email` and `password` fields in `pt-BR`).
- Renders `HTTP 200 OK` (`Content-Type: text/html; charset=utf-8`) with `Set-Cookie: mcphub_csrf=...` and full security headers (§4.1).
- Form submits `POST /oauth/authorize/login` (`application/x-www-form-urlencoded`) containing `csrf_token`, all validated OAuth parameters, and the `PluginLoginPrompt` input fields (`name`, `type`, `required`, `placeholder`, `helpText`).
- **Zero Secret Echoing:** Password/secret fields MUST have `autocomplete="current-password"` (or `"off"`), MUST NEVER be pre-filled with submitted values on validation error, and error banners MUST display only sanitized messages.

### 3.3 Credential Validation, AES-256-GCM Sealing & User Resolution (No `process.env`)

To preserve strict Web-Standards portability (zero `process.env`, zero direct plugin imports in `sso-session.ts` / `consent-routes.ts`):
- `ENCRYPTION_MASTER_KEY` is injected as `encryptionMasterKey: string` via `GatewayAppOptions` (or `options.config.encryptionMasterKey`) and compiled once into `IAesGcmCipher` via `createAesGcmCipher({ masterKey: encryptionMasterKey })` from `@mcphub/core`.
- Upstream credential validation is injected via:

```ts
export type UpstreamLoginVerifier = (
  pluginSlug: string,
  credentialsInput: Readonly<Record<string, string>>,
  signal?: AbortSignal,
) => Promise<UpstreamValidationResult>;

export interface PluginAuthDescriptor {
  readonly loginPrompt?: PluginLoginPrompt;
  readonly validateUpstream?: (
    input: Readonly<Record<string, unknown>>,
    signal?: AbortSignal,
  ) => Promise<UpstreamValidationResult>;
}
```

- When `POST /oauth/authorize/login` succeeds (`validation.valid === true`):
  1. **User Identity Resolution:**
     - If an active `mcphub_session` already exists (e.g., user is logged in as `userA` and is connecting a new `pluginSlug`), reuse `activeSession.user.id` and `activeSession.user.email`.
     - Otherwise, resolve email from `validation.email ?? credentialsInput.email ?? validation.upstreamAccountId`, check `const existingUser = await storage.getUserByEmail(resolvedEmail)`, and use `existingUser?.id ?? crypto.randomUUID()` with `await storage.upsertUser({ id: userId, email: resolvedEmail, nowIso })`. (Looking up `getUserByEmail` first prevents `UNIQUE(email)` conflicts when an existing user signs back in.)
  2. **AES-256-GCM Vault Sealing:**
     - Encrypt `validation.credentials` using `await cipher.encryptJson(validation.credentials, { aad: `${user.id}:${authorizeRequest.pluginSlug}` })`.
     - Persist via `await storage.upsertUserCredential({ userId: user.id, pluginSlug: authorizeRequest.pluginSlug, encryptedPayload, expiresAt: validation.expiresAt, nowIso })`.
  3. **SSO Session Issuance / Refresh:**
     - If no active `mcphub_session` existed, call `createSsoSession({ storage, userId: user.id, sessionTtlDays, now })` to obtain `setCookieHeader`.
     - Call `await storage.touchUserActivity(user.id, nowIso)`.
  4. **Authorization Code Issuance:**
     - Call `await issueAuthorizationCode({ storage, userId: user.id, authorizeRequest, now })`, clear `mcphub_csrf`, attach `Set-Cookie: mcphub_session=...` (when newly issued) onto the `302 Found` redirect `Response`, and return it to the OAuth client.

---

## 4. `POST` Action Endpoints, Security Headers & CSRF Verification

### 4.1 Mandatory Security Headers (`consent-ui.ts` & `consent-routes.ts`)

Every HTML response (`GET /oauth/authorize`, error re-renders) and every `POST /oauth/authorize/*` response MUST include:

| Header | Value |
| :--- | :--- |
| `Cache-Control` | `no-store` |
| `Pragma` | `no-cache` |
| `X-Frame-Options` | `DENY` |
| `Content-Security-Policy` | `default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'` |
| `X-Content-Type-Options` | `nosniff` |
| `Referrer-Policy` | `no-referrer` |

### 4.2 Bounded Form Parsing & OAuth 2.1 Re-Validation on `POST`

All three `POST` routes (`/oauth/authorize/consent`, `/oauth/authorize/login`, `/oauth/authorize/switch`) MUST:
1. Check infrastructure readiness (`appBaseUrl`, `storage`, `cipher` for `/login`); missing -> `503` JSON `server_misconfigured`.
2. Enforce `Content-Type: application/x-www-form-urlencoded` and stream-cap the body at `16 KB` (`CONSENT_FORM_MAX_BYTES = 16 * 1024`), rejecting oversized bodies with `413` and malformed UTF-8 / duplicate keys with `400`.
3. **Re-validate Phase 1 & Phase 2 OAuth 2.1 Parameters BEFORE trusting `redirect_uri` or `state`:**
   - Phase 1 (`client_id`, `redirect_uri` via `resolveOAuthClient`): failure returns `400` JSON (NEVER redirects).
   - Phase 2 (`state`, `response_type=code`, `code_challenge_method=S256`, `code_challenge`, `resource` -> `pluginSlug`, `scope`): failure returns `buildAuthorizeErrorRedirect(...)`.
   - This guarantees hidden form field tampering cannot forge an unverified `redirect_uri` or downgrade PKCE `S256`.
4. **Verify CSRF Token:**
   - Compare `extractCookieValue(request.headers.get('cookie'), MCPHUB_CSRF_COOKIE_NAME)` against `params.get('csrf_token')` using `verifyCsrfTokens`.
   - On mismatch or missing token: return `403` HTML/JSON error (`Invalid or missing CSRF token`) with `no-store` headers and NEVER issue an authorization code or mutate session/credential state.

### 4.3 Route-Specific Semantics

1. **`POST /oauth/authorize/consent`:**
   - Requires valid active `mcphub_session` (`resolveSsoSession`); if missing/expired, redirects `303` back to `GET /oauth/authorize?<validatedParams>` (which renders Case B login).
   - Reads `decision = params.get('decision')`:
     - If `decision === 'deny'`: clears `mcphub_csrf` and returns `buildAuthorizeErrorRedirect(authorizeRequest.redirectUri, 'access_denied', 'User denied access', authorizeRequest.state)`.
     - If `decision === 'allow'`: verifies `await storage.getUserCredential(session.user.id, authorizeRequest.pluginSlug) !== null` (if missing, redirects `303` to `GET /oauth/authorize?<validatedParams>`), clears `mcphub_csrf`, and returns `await issueAuthorizationCode({ storage, userId: session.user.id, authorizeRequest, now })`.
     - Any other `decision`: returns `400` sanitized error.
2. **`POST /oauth/authorize/login`:**
   - Extracts only declared `PluginLoginPrompt` field values (never forwarding OAuth/CSRF fields to `validateUpstream`).
   - Validates required fields are non-empty; if missing, re-renders `renderLoginPage` with `400` and a `pt-BR` validation message (fresh `mcphub_csrf` cookie).
   - Calls `verifier(authorizeRequest.pluginSlug, credentialsInput, request.signal)`.
   - If `result.valid === false`: re-renders `renderLoginPage` with `401` and `sanitizeUpstreamText(result.error)` (never echoing passwords/tokens).
   - If `result.valid === true`: executes §3.3 steps 1–4 (`upsertUser`, `encryptJson` + `upsertUserCredential`, `createSsoSession` if needed, `issueAuthorizationCode`).
3. **`POST /oauth/authorize/switch`:**
   - Calls `const clearSessionCookie = await revokeSsoSession(request, storage)` (deletes `web_sessions` row by `cookieHash` and produces `Max-Age=0` `mcphub_session` clear header).
   - Clears `mcphub_csrf` (`Max-Age=0`).
   - Builds `Location` targeting `resolvePublicUrl(appBaseUrl, '/oauth/authorize')` with strictly the re-validated OAuth 2.1 query parameters (`client_id`, `redirect_uri`, `response_type`, `code_challenge`, `code_challenge_method`, `resource`, `scope`, `state`).
   - Returns `303 See Other` with both `Set-Cookie` headers and security headers (§4.1), landing the user cleanly on the Case B upstream login screen.

### 4.4 XSS & Zero-Leakage Invariants (`4.4`)

- `escapeHtml(value)` MUST escape `&` (`&amp;`), `<` (`&lt;`), `>` (`&gt;`), `"` (`&quot;`), and `'` (`&#39;`).
- Every interpolated value (`user.email`, `client.clientName`, `client.clientId`, `pluginSlug`, `scope`, `loginPrompt` labels/descriptions, sanitized error messages, and hidden input values) MUST pass through `escapeHtml`.
- HTML responses, `Location` headers, and error responses MUST NEVER contain `rawSessionToken`, `cookieHash`, `encryptionMasterKey`, `ciphertext`, `iv`, `authTag`, or submitted upstream passwords/API keys.

---

## 5. Gateway Wiring, Barrel Exports & Verification Plan

### 5.1 `GatewayAppOptions` & `createApp` Wiring (`apps/mcp-gateway/src/index.ts`)

`GatewayAppOptions` adds:

```ts
export interface GatewayAppOptions {
  // ...existing TSK-02.1..TSK-02.6 fields...
  readonly encryptionMasterKey?: string;
  readonly sessionTtlDays?: number;
  readonly loginVerifier?: UpstreamLoginVerifier;
  readonly resolvePluginAuth?: (pluginSlug: string) => PluginAuthDescriptor | undefined;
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
```

Inside `createApp(options?)`:
- Resolves `encryptionMasterKey = options?.encryptionMasterKey ?? options?.config?.encryptionMasterKey`.
- When `options?.authorizeHandler` is NOT explicitly provided AND `encryptionMasterKey !== undefined` AND `options?.storage !== undefined` AND `appBaseUrl !== undefined`:
  - Creates the default `authorizeHandler = createSsoAuthorizeHandler(...)` and passes it to `registerOAuthHandshakeRoutes`.
  - Mounts `registerSsoConsentRoutes(app, ...)` for `POST /oauth/authorize/consent`, `POST /oauth/authorize/login`, and `POST /oauth/authorize/switch`.
- When `encryptionMasterKey` is omitted (e.g., existing `TSK-02.6` tests that test unconfigured `authorizeHandler`), `TSK-02.6`'s fail-closed `access_denied` behavior remains intact unless `registerSsoConsentRoutes` is explicitly configured.
- `apps/mcp-gateway/src/index.ts` re-exports all public symbols and types from `./oauth/sso-session.js`, `./oauth/consent-ui.js`, and `./oauth/consent-routes.js`.

### 5.2 Traceability Matrix (`docs/rules/core-invariants.md`)

| `core-invariants.md` Section | Spec Mapping (`sso-session-consent.md`) |
| :--- | :--- |
| **§2 SSO Session Cookie & Token Hygiene** | §2 (`mcphub_session` host-only omitting `Domain`, `Path=/`, `HttpOnly`, `Secure`, `SameSite=Lax`, 30–60d TTL; only `cookieHash` persisted in `web_sessions`; `deleteWebSessionByHash` on switch). |
| **§3 Multi-Tenant Vault & Encryption at Rest** | §3.3 (`createAesGcmCipher` AES-256-GCM with `ENCRYPTION_MASTER_KEY` and `aad: "${userId}:${pluginSlug}"`; `(userId, pluginSlug)` isolation; `touchUserActivity` on session resolution and login). |
| **§4 Secrets, Logging & Memory Hygiene** | §3.2, §4.4 (zero secret/password/key/token echoing in HTML, redirects, or errors; `sanitizeUpstreamText` on upstream login errors). |
| **§6 Isomorphic Portability & User-Facing Locale** | §1.1, §3.1–§3.2 (`pt-BR` portal copy per `AGENTS.md` Core Protocol; pure Web Standards with zero `node:*`, zero `process.env`, zero `Buffer`). |

### 5.3 Verification & Coverage Plan (QA Step 2 & Coder Step 3)

Before implementation begins, QA authors failing tests in:
- `apps/mcp-gateway/test/sso-session.test.ts`
- `apps/mcp-gateway/test/consent-flow.test.ts`

1. **SSO Session & CSRF Unit Matrix (`sso-session.test.ts`):**
   - `resolveSessionTtlSeconds`: accepts `30..60`, defaults to `30`, rejects `< 30`, `> 60`, non-integers.
   - `formatSessionCookie` / `formatClearSessionCookie`: verifies host-only (no `Domain=`), `Path=/`, `HttpOnly`, `Secure`, `SameSite=Lax`, `Max-Age`.
   - `extractSessionCookie` / `extractCookieValue`: multiple cookies, whitespace trimming, rejects oversized headers (`> 4096`), control chars, and duplicate cookie names.
   - `createSsoSession` / `resolveSsoSession` / `revokeSsoSession` against `:memory:` `SqliteStorageDriver`: verifies only `cookieHash` (64-char hex) is stored in `web_sessions`, expired sessions return `null`, purged/missing user deletes orphaned session and returns `null`, `touchUserActivity` updates `lastActivityAt`, and `revokeSsoSession` deletes the DB row and emits `Max-Age=0`.
   - `verifyCsrfTokens`: constant-time match, length mismatch, short token (`< 32`), and `null` rejection.
2. **Interactive Consent, Login & Account Switch Integration (`consent-flow.test.ts`):**
   - `GET /oauth/authorize` without `mcphub_session` -> renders `pt-BR` Upstream Login HTML (`200`), sets `mcphub_csrf` cookie, includes all §4.1 security headers (`CSP`, `X-Frame-Options: DENY`, `no-store`, etc.).
   - `GET /oauth/authorize` with active `mcphub_session` but no credential for `pluginSlug` -> renders Upstream Login HTML.
   - `GET /oauth/authorize` with active `mcphub_session` AND stored credential for `pluginSlug` -> renders `pt-BR` 1-Click Consent HTML showing `email`, `clientName`, `pluginSlug`, `scope`, `[Autorizar Acesso]`, `[Negar]`, and `[Trocar de Conta]`.
   - **XSS Escaping:** Adversarial `<script>alert(1)</script>"'` in `email`, `clientName`, `scope`, and sanitized error messages is strictly HTML-escaped in rendered views.
   - **CSRF & Tampering Guards:** Missing/mismatched `csrf_token` on `/consent`, `/login`, `/switch` returns `403` without mutating DB or issuing codes; tampered `redirect_uri` or `code_challenge_method=plain` on `POST` is rejected before any redirect or DB write.
   - **`POST /oauth/authorize/login`:** Rejects missing fields (`400`), handles `valid: false` (`401` sanitized error without echoing password), and on `valid: true` seals credentials with `createAesGcmCipher` (verified by round-trip `decryptJson` with `aad: "${userId}:${pluginSlug}"`), upserts user + credential, sets `mcphub_session`, and redirects `302` with a valid PKCE `S256` `code` exchangeable at `POST /oauth/token`.
   - **`POST /oauth/authorize/consent`:** `decision=allow` issues `code` (`302`); `decision=deny` redirects with `error=access_denied` preserving `state`.
   - **`POST /oauth/authorize/switch`:** Deletes `web_sessions` row, emits `Max-Age=0` `mcphub_session` clear header, and redirects `303` back to `GET /oauth/authorize?...` where the login screen is rendered.
   - **Live `createNodeGatewayServer` & Portability Gates:** End-to-end HTTP flow through `createNodeGatewayServer` + static check confirming zero `node:*`, zero `process.env`, zero `Buffer` across `apps/mcp-gateway/src/oauth/**`, `config.ts`, and `index.ts`.
   - `npm run build && npm run gate` passes with zero ESLint/Prettier/TypeScript issues and **100% V8 statement coverage** with zero `/* v8 ignore */`.
