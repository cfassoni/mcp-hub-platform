# Operational Backlog — MCP Hub Platform

Canonical operational task queue in `en-US`, distilled from the preliminary design docs in the Obsidian Vault (`02-PROJECTS/mcp-hub-platform/`).

- **Specs:** Write a short spec under `docs/architecture/` only when a task changes a public contract or touches auth, crypto, SSRF or tenant-isolation boundaries (`AGENTS.md` B3). The `Tier` column in older entries is historical.
- **Status Legend:** `todo` | `in-progress` | `blocked` | `deferred` | `done`

---

## Phase 0 — Governance & Repository Bootstrap

| ID | Task | Tier | Status | Dependencies | Notes |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TSK-00.1** | Governance & Agent Constraints Bootstrap (`AGENTS.md`, `CLAUDE.md`, `.gitignore`, `docs/`) | Trivial | done | None | Aligns governance with Vault architecture and `ai-memory` routing. |
| **TSK-00.2** | Day-0 Git & GitHub Bootstrap (`git init -b main`, `github-app init`, remote repo, branch protection) | Trivial | done | TSK-00.1 | Single Day-0 initial `main` commit per `AGENTS.md §2`; subsequent work uses branch + PR + `Closes #<issue>`. |

---

## Epic 01 — Monorepo Infrastructure & Platform Core (Phase 1)

| ID | Task | Tier | Status | Dependencies | Acceptance Criteria (DoD) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TSK-01.1** (#1) | Monorepo Scaffold (`npm workspaces`, TypeScript, Hono, `npm run gate`) | Standard | done | TSK-00.2 | Workspaces `apps/*`, `packages/*`, `plugins/*` wired with unified `lint`, `format:check`, `typecheck`, `test:coverage` via `npm run gate`. |
| **TSK-01.2** (#3) | `@mcphub/core` Contracts (`IMcpPlugin`, `IStorageDriver`, OAuth/Session types) | Complex | done | TSK-01.1 | Standalone spec at `docs/architecture/mcp-core-contracts.md`; strict TypeScript contracts, slug guards, and `UpstreamClientError` in `packages/mcp-core` matching `docs/rules/core-invariants.md`. |
| **TSK-01.3** (#4) | AES-256-GCM Encryption Engine (`crypto.subtle`) | Complex | done | TSK-01.2 | Standalone spec at `docs/architecture/aes-256-gcm-encryption.md`; Web Crypto AES-256-GCM cipher (`createAesGcmCipher`, `parseMasterKey`, `EncryptionError`) with 12-byte random IV, 128-bit auth tag verification, AAD binding, strict unpadded Base64url codec, and 100% V8 coverage. |
| **TSK-01.4** (#5) | SQLite Storage Driver (Node.js 26 `node:sqlite`, WAL mode) | Standard | done | TSK-01.3 | `IStorageDriver` implementation in `packages/storage-sqlite` (`@mcphub/storage-sqlite`) covering `users`, `user_credentials`, `oauth_clients`, `oauth_auth_codes`, `oauth_tokens`, and `web_sessions` with WAL mode and `ON DELETE CASCADE`; 100% coverage. |
| **TSK-01.5** (#6) | Cloudflare D1 Storage Driver | Standard | deferred | TSK-01.2 | Deferred to Post-MVP per PO VPS/Podman decision (`IStorageDriver` portability preserved in `@mcphub/core`). |
| **TSK-01.6** (#8) | OCI/Podman Packaging, Node.js 26 HTTP Entrypoint & `cloudflared` Config | Standard | done | TSK-01.4 | Rootless `Containerfile` (`node:26-slim`), `.containerignore`, `.env.example`, `deploy/cloudflared.example.yml`, pure Web-Standards config/cookie helpers (`apps/mcp-gateway/src/config.ts`), and Node.js 26 HTTP adapter (`apps/mcp-gateway/src/node-server.ts`, `bin/server.mjs`); 100% coverage. |

### Micro-Spec: `TSK-01.1` (#1) — Monorepo Scaffold & Quality Gate

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Root `npm workspaces` (`apps/*`, `packages/*`, `plugins/*`), shared `tsconfig.base.json`, ESLint 9 flat config, Prettier (ignoring `*.md`/`docs/`), Vitest + `@vitest/coverage-v8` (100% statement threshold), minimal `@mcphub/core` health payload helper, minimal `@mcphub/gateway` Hono `GET /health` vertical slice verifying cross-workspace ESM resolution, and `plugins/.gitkeep`.
   - *Non-Scope:* `IMcpPlugin`/`IStorageDriver` contracts (`TSK-01.2`), AES-256-GCM (`TSK-01.3`), SQLite/D1 drivers (`TSK-01.4`/`TSK-01.5`), OAuth endpoints, and GitHub Actions CI (`TSK-06.2`).
2. **Input/Output Contract:**
   - `@mcphub/core` exports `PLATFORM_NAME = 'mcp-hub-platform'`, `HealthPayload`, and `createHealthPayload(): HealthPayload` returning `{ status: 'ok', service: PLATFORM_NAME }`.
   - `@mcphub/gateway` exports `createApp(): Hono` handling `GET /health` with `200 OK` JSON matching `createHealthPayload()` (plus default export `createApp()`).
   - Root `npm run gate` runs `lint`, `format:check`, `typecheck`, and `test:coverage`.
3. **Invariants & Failure Modes:**
   - Strict TypeScript (`strict`, `noUncheckedIndexedAccess`, `verbatimModuleSyntax`, `NodeNext` ESM) and Web Standards only in `src/` (no Node-only APIs).
   - Custom export condition `@mcphub/source` resolves workspace TypeScript source during `typecheck` and Vitest runs; `npm run build` emits ESM `.js` + `.d.ts` into `dist/` without cross-workspace `rootDir` leaks.
   - `npm run gate` fails closed on any lint, format, type, or `<100%` statement coverage error.
4. **Verification Criteria:**
   - Pre-implementation `npm test` fails reproducibly on missing `src/` modules.
   - Post-implementation `npm run build` and `npm run gate` exit `0` with `100%` statement coverage on `packages/mcp-core/src` and `apps/mcp-gateway/src`.

### Micro-Spec: `TSK-01.4` (#5) — SQLite Storage Driver

1. **Scope & Explicit Non-Scope:**
   - *Scope:* New workspace package `packages/storage-sqlite` (`@mcphub/storage-sqlite`) implementing `@mcphub/core`'s frozen `IStorageDriver` on Node.js 26 built-in `node:sqlite` (`DatabaseSync`) with WAL mode, `PRAGMA foreign_keys = ON`, `ON DELETE CASCADE`, and 100% V8 coverage, preserving `@mcphub/core`'s zero-`node:*` portability invariant.
   - *Non-Scope:* Cloudflare D1 driver (`TSK-01.5`, deferred), OCI/Podman packaging (`TSK-01.6`), and OAuth/gateway routes (`Epics 02–03`).
2. **Input/Output Contract:**
   - Exports `SqliteStorageDriverOptions` (`{ readonly filename: string; readonly busyTimeoutMs?: number }`), `SqliteStorageDriver implements IStorageDriver`, and `createSqliteStorageDriver(options)`.
   - Implements all 20 async methods from `docs/architecture/mcp-core-contracts.md §3.4` over 6 tables (`users`, `user_credentials`, `oauth_clients`, `oauth_auth_codes`, `oauth_tokens`, `web_sessions`).
3. **Invariants & Failure Modes:**
   - All SQL queries 100% parameterized (zero SQL interpolation); `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`, and `PRAGMA synchronous = NORMAL`; `ON DELETE CASCADE` on all 4 user-owned child tables.
   - Enforces `assertValidPluginSlug` on `upsertUserCredential` and `saveAuthCode`, atomic `consumeAuthCode` (`UPDATE ... RETURNING`), transactional `issueAccessToken` (`BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`), `email.trim().toLowerCase()` normalization, strict `< cutoffIso` purge, and idempotent `migrate()` / `close()`.
4. **Verification Criteria:**
   - Pre-implementation red test fails reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 statement coverage), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-01.6` (#8) — OCI/Podman Packaging & Node.js 26 HTTP Entrypoint

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Rootless multi-stage OCI `Containerfile` (`node:26-slim`, `USER node`), `.containerignore`, `.env.example`, `deploy/cloudflared.example.yml` (staging vs friendly-user prod isolation), pure Web-Standards gateway config/cookie helpers (`apps/mcp-gateway/src/config.ts`), Node.js 26 `node:http` server adapter (`apps/mcp-gateway/src/node-server.ts`), and thin CLI launcher (`apps/mcp-gateway/bin/server.mjs`).
   - *Non-Scope:* OAuth 2.1 routes (`Epic 02`), Streamable HTTP transport (`Epic 03`), 60-day inactivity purge scheduler (`TSK-06.1`), and CD pipelines.
2. **Input/Output Contract:**
   - `parseGatewayConfig(env)` validates `HOST`, `PORT`, HTTPS-only `APP_BASE_URL` origin, `SQLITE_PATH`, `ENCRYPTION_MASTER_KEY` (via `parseMasterKey`), and `USER_INACTIVITY_TTL_DAYS`.
   - `resolvePublicUrl(appBaseUrl, pathname)` derives safe public URLs; `formatSessionCookie(value, maxAgeSeconds)` formats host-only `mcphub_session` cookie (omitting `Domain`); `createNodeGatewayServer` and `runGatewayProcess` run `@mcphub/gateway` over `node:http` with graceful shutdown.
3. **Invariants & Failure Modes:**
   - `apps/mcp-gateway/src/index.ts` and `config.ts` remain strictly Web Standards (zero `node:*`, zero `process.env`, zero `Buffer`); incoming `Request.url` derives strictly from `APP_BASE_URL` (ignoring untrusted `Host` / `X-Forwarded-*` headers); multi-`Set-Cookie` headers are preserved via `getSetCookie()`; container runs non-root (`USER node`) with `/data` volume and `/health` `HEALTHCHECK`.
4. **Verification Criteria:**
   - Pre-implementation red tests fail reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 coverage on `apps/mcp-gateway/src/**`), and `npm audit --audit-level=high` exit `0`.

---

## Epic 02 — Universal OAuth 2.1 Gateway (Phase 1)

| ID | Task | Tier | Status | Dependencies | Acceptance Criteria (DoD) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TSK-02.1** (#17) | Discovery Metadata Endpoints (RFC 8414 & RFC 9728) | Standard | done | TSK-01.2 | `GET /.well-known/oauth-authorization-server`, `GET /.well-known/oauth-protected-resource`, and `GET /.well-known/oauth-protected-resource/:slug/mcp` anchored strictly to `APP_BASE_URL` in `apps/mcp-gateway/src/oauth/discovery.ts`; 100% coverage. |
| **TSK-02.2** (#19) | Canonical MCP Challenge (`WWW-Authenticate`) | Standard | done | TSK-02.1 | Anonymous or malformed-auth calls to `/:slug/mcp` return `401` with `WWW-Authenticate: Bearer resource_metadata="..."` and `Cache-Control: no-store` in `apps/mcp-gateway/src/oauth/challenge.ts`; 100% coverage. |
| **TSK-02.3** (#21) | CIMD Validator with Anti-SSRF (Claude Web) | Complex | done | TSK-02.1 | Standalone spec at `docs/architecture/cimd-anti-ssrf.md`; HTTPS-only metadata fetch rejecting private/loopback/link-local IPs & unsafe redirects, Node.js 26 DNS-pinning adapter, 64 KB cap, 5s timeout, 1h TTL cache + singleflight, 100% coverage. |
| **TSK-02.4** (#23) | Dynamic Client Registration — DCR RFC 7591 (Gemini / VS Code) | Standard | done | TSK-01.4 | `POST /oauth/register` validating RFC 7591 public PKCE metadata (`16 KB` cap, HTTPS or RFC 8252 loopback `redirect_uris`, `client_id`/`client_secret` rejection, non-collision guard) and persisting `kind: 'dcr'` clients via `IStorageDriver` in `apps/mcp-gateway/src/oauth/dcr.ts`; 100% coverage. |
| **TSK-02.5** (#28) | Static Pre-Configured Clients (ChatGPT) | Trivial | done | TSK-02.1 | Validates static `client_id="chatgpt"` strictly against official OpenAI callback origins (`https://chat.openai.com/aip/...`, `https://chatgpt.com/aip/...`) in `apps/mcp-gateway/src/oauth/static-clients.ts`; 100% coverage. |
| **TSK-02.6** (#30) | OAuth 2.1 Handshake with PKCE S256 & Token Exchange | Complex | done | TSK-02.3, TSK-02.4, TSK-02.5 | Standalone spec at `docs/architecture/oauth21-pkce-handshake.md`; `/oauth/authorize` and `/oauth/token` enforcing PKCE `S256`, Triad resolution, RFC 8707 `resource` binding, hashed token storage, and scoped issuance in `apps/mcp-gateway/src/oauth/{pkce,client-resolver,handshake}.ts`; 100% coverage. |
| **TSK-02.7** (#32) | SSO Session Management (`mcphub_session` Cookie & 1-Click Consent) | Complex | done | TSK-02.6 | Standalone spec at `docs/architecture/sso-session-consent.md`; host-only `HttpOnly`, `Secure`, `SameSite=Lax` 30–60d `mcphub_session` cookie, CSRF-protected 1-click consent, upstream login with AES-256-GCM vault sealing, and account switch flow in `apps/mcp-gateway/src/oauth/{sso-session,consent-ui,consent-routes}.ts`; 100% coverage. |
| **TSK-02.8** (#34) | Token Auto-Rotation & Hygiene | Standard | done | TSK-02.6 | Verified and hardened atomic prior-token revocation across `(user_id, client_id)` pairs on `POST /oauth/token` and `IStorageDriver` in `apps/mcp-gateway/test/token-rotation.test.ts`; 100% coverage. |
| **TSK-02.9** (#108) | OAuth 2.1 Refresh Tokens with Rotation (`grant_type=refresh_token`) | Complex | done | TSK-02.8 | Standalone spec `docs/architecture/oauth21-refresh-tokens.md` (PO approval gate); hashed-only refresh token persistence in `IStorageDriver` & SQLite (`ON DELETE CASCADE`), RFC 8414/DCR `refresh_token` support, atomic rotation + reuse-triggered revocation in `POST /oauth/token`, keeping 1h `access_token` TTL; 100% coverage. |

### Micro-Spec: `TSK-02.1` (#17) — Discovery Metadata Endpoints (RFC 8414 & RFC 9728)

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Pure Web-Standards RFC 8414 (`GET /.well-known/oauth-authorization-server`) and RFC 9728 (`GET /.well-known/oauth-protected-resource` and path-scoped `GET /.well-known/oauth-protected-resource/:slug/mcp`) discovery metadata builders and Hono route registration in `apps/mcp-gateway/src/oauth/discovery.ts`, wired into `createApp`.
   - *Non-Scope:* `401 WWW-Authenticate` challenge (`TSK-02.2`), CIMD Anti-SSRF fetcher (`TSK-02.3`), `/oauth/register` (`TSK-02.4`), `/oauth/authorize` & `/oauth/token` (`TSK-02.6`), and ad-hoc manifest endpoints (`/.well-known/mcp-app.json` strictly forbidden).
2. **Input/Output Contract:**
   - `buildAuthorizationServerMetadata(appBaseUrl, options?)` returns RFC 8414 JSON (`issuer`, `authorization_endpoint` `/oauth/authorize`, `token_endpoint` `/oauth/token`, `registration_endpoint` `/oauth/register`, `response_types_supported: ['code']`, `grant_types_supported: ['authorization_code']`, `code_challenge_methods_supported: ['S256']`, `token_endpoint_auth_methods_supported: ['none']`, `client_id_metadata_document_supported: true`, optional `scopes_supported` when non-empty).
   - `buildProtectedResourceMetadata(appBaseUrl, options?)` returns RFC 9728 JSON (`resource`, `authorization_servers: [origin]`, `bearer_methods_supported: ['header']`, optional `scopes_supported` when non-empty).
   - `GatewayAppOptions` adds optional `appBaseUrl?: string` and `scopesSupported?: readonly string[]`; `createApp` resolves `appBaseUrl ?? config?.appBaseUrl` and wires `registerDiscoveryRoutes`.
3. **Invariants & Failure Modes:**
   - All metadata URLs derive exclusively from configured HTTPS `APP_BASE_URL` (never `c.req.url`, `Host`, or `X-Forwarded-*`); fail closed with `503` JSON (`{ error: 'server_misconfigured', error_description: 'APP_BASE_URL is not configured' }`) when `appBaseUrl` is absent; reject invalid `:slug` on `/.well-known/oauth-protected-resource/:slug/mcp` with `404` (`isValidPluginSlug`); emit `Cache-Control: public, max-age=300`; zero `node:*`, zero `process.env`, zero `Buffer` in `discovery.ts`.
4. **Verification Criteria:**
   - Pre-implementation red test fails reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 coverage), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-02.2` (#19) — Canonical MCP Challenge (`WWW-Authenticate`)

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Pure Web-Standards RFC 9728 §5.1 / RFC 6750 §3 challenge builder (`buildWwwAuthenticateHeader`), Bearer extractor (`extractBearerToken`), `401` response helper (`createUnauthorizedResponse`), and Hono middleware (`registerMcpChallengeMiddleware` / `createMcpChallengeMiddleware`) mounted on `/:slug/mcp` in `apps/mcp-gateway/src/oauth/challenge.ts` and `createApp`.
   - *Non-Scope:* Bearer token DB validation & credential decryption (`TSK-03.3`), plugin dispatch (`TSK-03.1`), Streamable HTTP transport (`TSK-03.2`), and OAuth token issuance (`TSK-02.6`).
2. **Input/Output Contract:**
   - `buildWwwAuthenticateHeader(appBaseUrl, options?)` formats `Bearer resource_metadata="https://<APP_BASE_URL>/.well-known/oauth-protected-resource"` (plus optional `scope`, `error`, `error_description` parameters with strict header-injection validation).
   - `extractBearerToken(authorizationHeader)` parses `Bearer <token>` (case-insensitive scheme, strict RFC 6750 token characters) returning `string | null`.
   - Middleware mounted on `/:slug/mcp` enforces valid plugin slug (`404` if invalid), configured `APP_BASE_URL` (`503` fail-closed if missing), and Bearer presence (`401` + `WWW-Authenticate` + `Cache-Control: no-store` JSON `{ error: 'unauthorized', error_description: 'Authentication required' }` if missing/malformed; `await next()` when syntactically valid Bearer token is present).
3. **Invariants & Failure Modes:**
   - `resource_metadata` URL derives exclusively from configured HTTPS `APP_BASE_URL` (never `c.req.url`, `Host`, or `X-Forwarded-*`); rejects CR/LF/quotes/backslashes/control chars in header parameters; applies across all HTTP methods (`GET`, `POST`, `DELETE`) on `/:slug/mcp` without affecting `/health` or `/.well-known/*`; zero `node:*`, zero `process.env`, zero `Buffer` in `apps/mcp-gateway/src/oauth/challenge.ts`.
4. **Verification Criteria:**
   - Pre-implementation red test fails reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 coverage), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-02.4` (#23) — Dynamic Client Registration (DCR RFC 7591)

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Pure Web-Standards RFC 7591 `POST /oauth/register` handler (`registerDcrRoutes`), request validator (`validateDcrRegistrationRequest`), and client registration service in `apps/mcp-gateway/src/oauth/dcr.ts`, wired into `createApp` and exported from `apps/mcp-gateway/src/index.ts`.
   - *Non-Scope:* Confidential client secret issuance (`client_secret_post`/`client_secret_basic`), registration access tokens (`RFC 7592`), custom non-HTTP URI schemes, `/oauth/authorize` & `/oauth/token` (`TSK-02.6`), and `client_id="chatgpt"` static validation (`TSK-02.5`).
2. **Input/Output Contract:**
   - Accepts `POST /oauth/register` with `Content-Type: application/json` (<= 16 KB) containing `redirect_uris` (1..32 HTTPS or RFC 8252 loopback HTTP `localhost`/`127.0.0.1`/`[::1]` URIs without fragments or credentials, deduplicated preserving order), optional `client_name` (trimmed 1..256 chars), optional `grant_types` (non-empty array containing `'authorization_code'` and only `'authorization_code'`/`'refresh_token'`), optional `response_types` (non-empty array containing only `'code'`), optional `token_endpoint_auth_method` (`'none'`), and optional `scope` (space-separated RFC 6749 tokens, <= 1024 chars); forbids caller-supplied `client_id` and `client_secret` and ignores unknown informational RFC 7591 fields.
   - Generates `client_id` as `dcr_${crypto.randomUUID()}` (or injected `generateClientId` via `dcrOptions`), verifies non-collision via `IStorageDriver.getOAuthClient`, persists `{ clientId, kind: 'dcr', clientName, redirectUris, scope, tokenEndpointAuthMethod: 'none', nowIso }` via `IStorageDriver.upsertOAuthClient`, and returns `201 Created` (`Cache-Control: no-store`) with RFC 7591 registration JSON (`client_id`, `client_id_issued_at`, `redirect_uris`, `grant_types: ['authorization_code']`, `response_types: ['code']`, `token_endpoint_auth_method: 'none'`, optional `client_name`, optional `scope`).
3. **Invariants & Failure Modes:**
   - Fails closed with `503` (`{ error: 'server_misconfigured', error_description: 'Storage driver is not configured' }`, `Cache-Control: no-store`) when `storage` is unconfigured; rejects oversized payloads with `413` (`invalid_client_metadata`); rejects invalid `redirect_uris` with `400` (`invalid_redirect_uri`), malformed JSON/Content-Type/unsupported metadata with `400` (`invalid_client_metadata`), and `client_id` collisions or storage failures with `500` (`server_error`, no internal detail leakage); zero `node:*`, zero `process.env`, zero `Buffer` in `apps/mcp-gateway/src/oauth/dcr.ts`.
4. **Verification Criteria:**
   - Pre-implementation red test (`apps/mcp-gateway/test/dcr.test.ts`) fails reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 coverage, zero `/* v8 ignore */`), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-02.8` (#34) — Token Auto-Rotation & Hygiene

1. **Scope & Explicit Non-Scope:**
   - *Scope:* End-to-end verification and hardening of OAuth 2.1 access token auto-rotation and token hygiene across `POST /oauth/token` (`apps/mcp-gateway/src/oauth/handshake.ts`) and `IStorageDriver` (`packages/storage-sqlite/src/sqlite-storage-driver.ts`) in `apps/mcp-gateway/test/token-rotation.test.ts`.
   - *Non-Scope:* OAuth 2.0 refresh tokens, MCP Bearer auth middleware (`TSK-03.3`), 60-day inactivity user purge (`TSK-06.1`), and Cloudflare D1 driver (`TSK-01.5`, deferred).
2. **Input/Output Contract:**
   - Every `POST /oauth/token` exchange delegates atomically to `IStorageDriver.issueAccessToken(input)`, returning `{ access_token, token_type: 'Bearer', expires_in, scope? }` with `Cache-Control: no-store` and `Pragma: no-cache`, storing only SHA-256 `token_hash` (never plaintext).
   - `IStorageDriver.revokeClientTokens(userId, clientId, revokedAtIso)` revokes all active (`revoked_at IS NULL`) tokens for `(userId, clientId)` and returns the count of newly revoked tokens.
3. **Invariants & Failure Modes:**
   - Issuing a new access token for `(userId, clientId)` (including across different `pluginSlug`s or at the same `createdAt` timestamp) atomically revokes all prior active tokens for that `(userId, clientId)` pair (`revoked_at = createdAt`) without altering already-revoked tokens' historical `revoked_at`.
   - Rotation is strictly scoped to `(userId, clientId)`: tokens for other `clientId`s of the same user (Triad: `static`, `cimd`, `dcr`) and tokens for other `userId`s of the same client remain active.
   - Storage failures during `issueAccessToken` roll back prior-token revocation atomically and return `500 server_error` without leaking internal details.
4. **Verification Criteria:**
   - Dedicated `apps/mcp-gateway/test/token-rotation.test.ts` covers same-pair rotation (same/different plugin, same-millisecond, 3-generation `revoked_at` preservation), cross-client/cross-user isolation, atomic rollback on failure, and `revokeClientTokens` hygiene; `npm run build`, `npm run gate` (100% V8 statement coverage), and `npm audit --audit-level=high` exit `0`.

---

## Epic 03 — Dynamic Plugin Routing & Streamable HTTP Transport (Phase 1)

| ID | Task | Tier | Status | Dependencies | Acceptance Criteria (DoD) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TSK-03.1** (#38) | Multi-Tenant Slug Router (`/:slug/mcp`) | Standard | done | TSK-01.2 | Dynamic Hono `PluginRegistry` and `/:slug/mcp` router (`apps/mcp-gateway/src/mcp/slug-router.ts`) dispatching `GET`/`POST`/`DELETE` to registered `IMcpPlugin` instances by slug; 100% coverage. |
| **TSK-03.2** (#40) | Official Streamable HTTP Transport (`MCP 2026-07-28`) | Complex | done | TSK-03.1 | Standalone spec at `docs/architecture/streamable-http-transport.md`; bidirectional Streamable HTTP MCP transport with SEP-973 metadata in `apps/mcp-gateway/src/mcp/streamable-http.ts`; zero legacy SSE endpoints; 100% coverage. |
| **TSK-03.3** (#42) | Auth Middleware & Decrypted Session Injection | Complex | done | TSK-02.6, TSK-03.1 | Standalone spec at `docs/architecture/mcp-auth-session-injection.md`; validates Bearer token, enforces cross-plugin isolation, updates `last_activity_at`, decrypts tenant credentials (`AES-256-GCM`), and injects scoped `PluginExecutionContext` in `apps/mcp-gateway/src/mcp/auth-context.ts`; 100% coverage. |

### Micro-Spec: `TSK-03.1` (#38) — Multi-Tenant Slug Router (`/:slug/mcp`)

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Pure Web-Standards `PluginRegistry` (`createPluginRegistry`, `PluginRegistry`) and dynamic Hono `/:slug/mcp` router (`registerMcpSlugRouter`) in `apps/mcp-gateway/src/mcp/slug-router.ts`, wired into `createApp` and exported from `apps/mcp-gateway/src/index.ts`.
   - *Non-Scope:* MCP Streamable HTTP JSON-RPC/SSE transport (`TSK-03.2`), Bearer token DB validation & credential decryption (`TSK-03.3`), legacy SSE endpoints (prohibited), and FIA Invest plugin implementation (`Epic 04`).
2. **Input/Output Contract:**
   - `createPluginRegistry(plugins?)` validates each `IMcpPlugin.metadata.slug` via `assertValidPluginSlug`, rejects duplicate slugs, and exposes `get(slug)`, `has(slug)`, `list()`, and `slugs()`.
   - `registerMcpSlugRouter(app, { registry, dispatch? })` mounts `GET`, `POST`, and `DELETE` on `/:slug/mcp`: rejects invalid or unregistered slugs with `404` (`{ error: 'not_found', error_description: 'Plugin not found' }`, `Cache-Control: no-store`); delegates registered slugs to `dispatch({ request, plugin, slug })` (returning `501 not_implemented` with `Cache-Control: no-store` if `dispatch` is unconfigured).
   - `GatewayAppOptions` adds optional `plugins?: readonly IMcpPlugin[] | PluginRegistry` and `mcpDispatch?: McpPluginDispatchHandler`.
3. **Invariants & Failure Modes:**
   - Zero `node:*`, zero `process.env`, zero `Buffer` in `apps/mcp-gateway/src/mcp/slug-router.ts`.
   - Uncaught synchronous/async errors in `dispatch` fail closed with `500` (`{ error: 'server_error', error_description: 'Plugin dispatch failed' }`, `Cache-Control: no-store`) without leaking internal details.
   - Preserves `registerMcpChallengeMiddleware` ordering so anonymous `/:slug/mcp` requests still receive `401 WWW-Authenticate` before reaching slug dispatch.
4. **Verification Criteria:**
   - Pre-implementation red test (`apps/mcp-gateway/test/slug-router.test.ts`) fails reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 coverage, zero `/* v8 ignore */`), and `npm audit --audit-level=high` exit `0`.

---

## Epic 04 — FIA Invest Connector (`plugins/fiainvest`) (Phase 2)

> **Locale Note:** Per `AGENTS.md` Core Protocol, user-facing MCP tool/resource/prompt names and descriptions for `plugins/fiainvest` use `pt-BR` as defined in the Vault plugin specification (`02-PROJECTS/mcp-hub-platform/plugins/fiainvest/`).

| ID | Task | Tier | Status | Dependencies | Acceptance Criteria (DoD) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TSK-04.1** (#44) | Resilient `FiaInvestClient` & Real JSON Fixtures | Standard | done | TSK-01.2 | Typed `fetch` client (`AbortSignal.timeout(30_000)`), JWT login, singleflight 401 refresh, sanitized `UpstreamClientError`, and offline DRF JSON fixtures in `plugins/fiainvest`; 100% coverage. |
| **TSK-04.2** (#46) | Dynamic Wallet & Option Expiration Discovery | Standard | done | TSK-04.1 | Resolves friendly wallet names via `simplified_list` and nearest option expiration via `option_expiration_dates` with TTL cache and fail-closed `UpstreamClientError` in `plugins/fiainvest/src/discovery.ts`; 100% coverage. |
| **TSK-04.3** (#48) | 8 Passive Context Resources (`fiainvest://*`) | Standard | done | TSK-04.1 | Exposes all 8 `fiainvest://*` passive MCP resources with `pt-BR` metadata and `application/json` pass-through fidelity in `plugins/fiainvest/src/resources.ts`; 100% coverage. |
| **TSK-04.4** (#50) | 13 Operational & Analytical Tools (`pt-BR`) | Complex | done | TSK-04.2 | Standalone spec at `docs/architecture/fiainvest-tools.md`; implements all 13 FIA Invest tools in `plugins/fiainvest/src/tools.ts` validated against 19 offline DRF fixtures with 100% statement coverage. |
| **TSK-04.5** (#52) | 2 Guided Prompts (`rotina-diaria-fia`, `analise-cenario-vencimento`) | Standard | done | TSK-04.4 | Exposes both `pt-BR` guided workflows (`plugins/fiainvest/src/prompts.ts`) and assembles the complete `IMcpPlugin` factory (`createFiaInvestPlugin` in `plugins/fiainvest/src/plugin.ts`); 100% coverage. |

### Micro-Spec: `TSK-04.1` (#44) — Resilient `FiaInvestClient` & Real JSON Fixtures

1. **Scope & Explicit Non-Scope:**
   - *Scope:* New workspace package `plugins/fiainvest` (`@mcphub/plugin-fiainvest`) with pure Web-Standards typed `FiaInvestClient` (`plugins/fiainvest/src/client.ts`), barrel exports (`plugins/fiainvest/src/index.ts`), root `package.json` `build` script wiring, and authentic offline DRF JSON fixtures under `plugins/fiainvest/test/fixtures/`.
   - *Non-Scope:* Wallet/option expiration discovery helpers (`TSK-04.2`), 8 passive `fiainvest://*` resources (`TSK-04.3`), 13 MCP tools (`TSK-04.4`), 2 guided prompts (`TSK-04.5`), and gateway plugin registration.
2. **Input/Output Contract:**
   - `createFiaInvestClient(options?)` configures `baseUrl` (default `https://fiainvest.com`, HTTPS-only), `fetchFn` (default `globalThis.fetch`), `timeoutMs` (minimum `30_000`, default `30_000`), initial `tokens` (`{ access, refresh }`), and `onTokensRefreshed(tokens)` callback.
   - `login(email, password, signal?)` calls `POST /api/auth/login/` and returns authentic `FiaInvestLoginResponse` (`access`, `refresh`, `user`).
   - `refreshAccessToken(refreshToken?, signal?)` calls `POST /api/auth/token/refresh/` (singleflight coalescing concurrent refreshes) and returns `{ access, refresh? }`.
   - `get<T>(path, query?, signal?)` and `post<T>(path, body?, signal?)` execute authenticated Bearer requests, transparently refresh + retry once on HTTP `401` (calling `onTokensRefreshed` if provided), and pass through upstream JSON untouched.
3. **Invariants & Failure Modes:**
   - Zero `node:*`, zero `process.env`, zero `Buffer`, zero `/* v8 ignore */` in `plugins/fiainvest/src/`.
   - Enforces `AbortSignal.timeout(timeoutMs)` (with `timeoutMs >= 30_000`) composed with optional caller `signal` via `AbortSignal.any`.
   - HTTP errors, network/timeout failures, and invalid JSON wrap into `UpstreamClientError` (`pluginSlug: 'fiainvest'`, `sanitizeUpstreamText`-scrubbed body/message, never leaking JWTs, passwords, or headers); `408`/`429`/`5xx`/network timeouts mark `retryable: true`.
   - Offline JSON fixtures under `plugins/fiainvest/test/fixtures/` match authentic DRF schemas with synthetic/anonymized values only (zero real PII/credentials).
4. **Verification Criteria:**
   - Pre-implementation red test (`plugins/fiainvest/test/client.test.ts`) fails reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 coverage on `plugins/fiainvest/src/**`), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-04.2` (#46) — Dynamic Wallet & Option Expiration Discovery

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Pure Web-Standards dynamic discovery module (`plugins/fiainvest/src/discovery.ts`, re-exported from `plugins/fiainvest/src/index.ts`) with TTL-cached `GET /api/wallet/wallets/simplified_list/` wallet resolution and `GET /api/options_income/option_expiration_dates/` nearest-expiration resolution, plus offline JSON fixtures (`simplified-list.json`, `option-expiration-dates.json`).
   - *Non-Scope:* 8 passive `fiainvest://*` resources (`TSK-04.3`), 13 operational/analytical tools (`TSK-04.4`), and 2 guided prompts (`TSK-04.5`).
2. **Input/Output Contract:**
   - `createFiaInvestDiscovery(client, options?)` accepts `{ cacheTtlMs?, now? }` and exposes:
     - `listWallets(options?)`: fetches/caches `SimplifiedWallet[]` from `GET /api/wallet/wallets/simplified_list/` (optional `walletType`, `forceRefresh`, `signal`).
     - `resolveWallet(nameOrId?, options?)`: resolves an `active` wallet by exact `id`, accent/case-insensitive `name`/`code`, or unique `name` substring; when `nameOrId` is omitted, returns the first active wallet.
     - `listOptionExpirationDates(options?)`: fetches/caches sorted `YYYY-MM-DD` dates from `GET /api/options_income/option_expiration_dates/`.
     - `resolveNearestExpirationDate(referenceDate?, options?)`: returns the earliest `YYYY-MM-DD` expiration `>= referenceDate` (default today UTC `YYYY-MM-DD`).
3. **Invariants & Failure Modes:**
   - Zero static date/UUID guessing: missing/unknown/ambiguous wallets and missing upcoming expiration dates fail closed with sanitized `UpstreamClientError` (`pluginSlug: 'fiainvest'`).
   - Zero `node:*`, zero `process.env`, zero `Buffer`, zero `/* v8 ignore */` in `plugins/fiainvest/src/discovery.ts`.
4. **Verification Criteria:**
   - Pre-implementation red test (`plugins/fiainvest/test/discovery.test.ts`) fails reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 coverage on `plugins/fiainvest/src/**`), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-04.3` (#48) — 8 Passive Context Resources (`fiainvest://*`)

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Pure Web-Standards `createFiaInvestResources(client, signal?)` (`plugins/fiainvest/src/resources.ts`, re-exported from `plugins/fiainvest/src/index.ts`) exposing all 8 `fiainvest://*` `ResourceDefinition` entries with `pt-BR` names/descriptions and `application/json` pass-through payloads, plus offline DRF JSON fixtures.
   - *Non-Scope:* 13 operational/analytical tools (`TSK-04.4`), 2 guided prompts (`TSK-04.5`), and full `IMcpPlugin` factory assembly (`TSK-04.5`).
2. **Input/Output Contract:**
   - `FIAINVEST_RESOURCE_URIS` and `createFiaInvestResources(client, signal?)` expose the 8 canonical `ResourceDefinition`s:
     - `fiainvest://notificacoes/recentes` (`GET /api/user/communications/?type=unread`)
     - `fiainvest://dashboard/resumo` (`day_partial_result`, `account_cashflow`, `account_delta_history`)
     - `fiainvest://carteiras/posicoes` (`simplified_list`, `current_positions`, `account_open_options_positions`)
     - `fiainvest://posicoes/eventos` (`GET /api/wallet/position_events/`)
     - `fiainvest://ranking/ia-atual` (`ranking_ia_sharpe`, `clusters`)
     - `fiainvest://configuracoes/parametros` (`GET /api/user/personalization_parameters/`)
     - `fiainvest://mercado/calendario` (`GET /api/resources/calendar/`)
     - `fiainvest://opcoes/vencimentos` (`GET /api/options_income/option_expiration_dates/`)
   - Each `read(uri)` returns `[{ uri, mimeType: 'application/json', text: JSON.stringify(rawUpstream) }]` without mutating or rounding upstream values.
3. **Invariants & Failure Modes:**
   - Zero `node:*`, zero `process.env`, zero `Buffer`, zero `/* v8 ignore */` in `plugins/fiainvest/src/resources.ts`.
   - Upstream failures propagate as sanitized `UpstreamClientError`; calling `read(wrongUri)` throws `UpstreamClientError(404)`.
4. **Verification Criteria:**
   - Pre-implementation red test (`plugins/fiainvest/test/resources.test.ts`) fails reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 coverage on `plugins/fiainvest/src/**`), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-04.5` (#52) — 2 Guided Prompts & `IMcpPlugin` Assembly

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Pure Web-Standards `createFiaInvestPrompts()` (`plugins/fiainvest/src/prompts.ts`) exposing `rotina-diaria-fia` and `analise-cenario-vencimento` in `pt-BR`, plus complete `IMcpPlugin` factory `createFiaInvestPlugin(options?)` (`plugins/fiainvest/src/plugin.ts`) and barrel exports (`plugins/fiainvest/src/index.ts`).
   - *Non-Scope:* Gateway plugin registration (`apps/mcp-gateway`) and web portal onboarding UI (`Epic 05`).
2. **Input/Output Contract:**
   - `FIAINVEST_PROMPT_NAMES = ['rotina-diaria-fia', 'analise-cenario-vencimento'] as const` and `createFiaInvestPrompts()` returning `PromptDefinition[]` with `pt-BR` metadata, optional arguments (`nome_carteira` for `rotina-diaria-fia`; `base_ticker`, `expiration_date` for `analise-cenario-vencimento`), and `get(args)` returning `PromptResult` orchestrating the corresponding `TSK-04.4` tools.
   - `createFiaInvestPlugin(options?)` returns an `IMcpPlugin` (`slug: 'fiainvest'`, `locale: 'pt-BR'`, `category: 'investments'`) implementing `getAuthRequirements()` (`authType: 'credentials'`, `loginPrompt`, `validateUpstream` via `POST /api/auth/login/`, `refreshUpstream` via `POST /api/auth/token/refresh/`), `registerResources`, `registerTools`, and `registerPrompts` wired to `ctx.credentials` and `ctx.updateCredentials`.
3. **Invariants & Failure Modes:**
   - Zero `node:*`, zero `process.env`, zero `Buffer`, zero `/* v8 ignore */` in `plugins/fiainvest/src/{prompts,plugin}.ts`.
   - `validateUpstream` / `refreshUpstream` return `{ valid: false, error }` sanitized via `sanitizeUpstreamText` on invalid input or upstream failure; `registerResources` / `registerTools` fail closed with `UpstreamClientError(401)` if `ctx.credentials` lacks valid `access` and `refresh` strings.
4. **Verification Criteria:**
   - Pre-implementation red test (`plugins/fiainvest/test/prompts-plugin.test.ts`) fails reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 coverage on `plugins/fiainvest/src/**`), and `npm audit --audit-level=high` exit `0`.

---

## Epic 05 — Onboarding Web Portal (`apps/hub-web`) (Phase 3)

| ID | Task | Tier | Status | Dependencies | Acceptance Criteria (DoD) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TSK-05.1** (#54) | Hub Landing Page & Connector Catalog | Standard | done | TSK-01.1 | Responsive portal presenting the platform and active connectors (`pt-BR` user-facing copy). |
| **TSK-05.2** (#56) | Onboarding Card & Client Connection Snippets | Trivial | done | TSK-05.1 | Direct MCP URL + setup snippets for Claude Desktop, Claude Web, ChatGPT, Cursor. Copy is click-to-select (`user-select: all`) because the portal CSP forbids scripts. |
| **TSK-05.3** (#58) | Responsive Authorization & Consent UI | Standard | done | TSK-02.7 | Clean upstream login and 1-click agent authorization views. |

### Micro-Spec: `TSK-05.1` (#54) — Hub Landing Page & Connector Catalog

1. **Scope & Explicit Non-Scope:**
   - *Scope:* New workspace package `apps/hub-web` (`@mcphub/hub-web`) with pure Web-Standards connector catalog builder (`apps/hub-web/src/catalog.ts`), responsive `pt-BR` HTML landing page renderer (`apps/hub-web/src/landing-page.ts`), Hono `GET /` route/app (`apps/hub-web/src/routes.ts`), barrel exports (`apps/hub-web/src/index.ts`), wiring `GET /` into `apps/mcp-gateway` (`createApp`), and updating root `package.json` `build` + `Containerfile` for `@mcphub/hub-web`.
   - *Non-Scope:* Onboarding copy-to-clipboard cards & client setup snippets (`TSK-05.2`), responsive OAuth login/consent UI refactor (`TSK-05.3`), and client-side JS bundles.
2. **Input/Output Contract:**
   - `buildConnectorCatalog(plugins, appBaseUrl?)` maps `IMcpPlugin[]` (using `assertValidPluginSlug`) to deterministically sorted `ConnectorCatalogEntry[]` (`slug`, `name`, `version`, `description`, `category`, `locale`, `mcpUrl`), deriving `mcpUrl` strictly from HTTPS `appBaseUrl` when provided or relative `/${slug}/mcp` otherwise.
   - `renderHubLandingPage({ connectors, appBaseUrl?, platformName? })` returns responsive HTML5 (`pt-BR` copy, viewport meta, CSS Grid cards, `pt-BR` empty state when `connectors` is empty) with all dynamic strings HTML-escaped.
   - `registerHubWebRoutes(app, options?)` and `createHubWebApp(options?)` serve `GET /` with `200 OK`, `Content-Type: text/html; charset=utf-8`, and `HUB_WEB_SECURITY_HEADERS` (`no-store`, `X-Frame-Options: DENY`, `CSP default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'`).
3. **Invariants & Failure Modes:**
   - Zero `node:*`, zero `process.env`, zero `Buffer`, zero `/* v8 ignore */` in `apps/hub-web/src/`.
   - Never derives public URLs from untrusted `Host` or `X-Forwarded-*` headers; rejects non-HTTPS `appBaseUrl` when provided; escapes all HTML-interpolated metadata against XSS.
4. **Verification Criteria:**
   - Pre-implementation red test (`apps/hub-web/test/hub-web.test.ts`) fails reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 statement coverage on `apps/hub-web/src/catalog.ts` and critical flow tests), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-05.3` (#58) — Responsive Authorization & Consent UI

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Refine `PORTAL_STYLES`/markup in `apps/mcp-gateway/src/oauth/consent-ui.ts` for mobile-first responsive login and 1-click consent views: `@media (max-width: 480px)` stacked full-width actions, `min-height: 44px` tap targets, `16px` inputs (no iOS zoom), `:focus-visible` rings, `color-scheme` light/dark via `prefers-color-scheme`, "MCP Hub" brand header, `autocomplete="username"` for email/text login fields.
   - *Non-Scope:* Routes, CSRF, cookies, form field names/actions, CSP/headers, client-side JS.
2. **Input/Output Contract:** `renderLoginPage` / `renderConsentPage` signatures and form contracts unchanged; output HTML gains the responsive CSS and brand header.
3. **Invariants & Failure Modes:** All dynamic strings stay HTML-escaped; CSP unchanged (`style-src 'unsafe-inline'`, no scripts); zero `/* v8 ignore */`.
4. **Verification Criteria:** Red test in `apps/mcp-gateway/test/consent-ui-responsive.test.ts` fails pre-change; `npm run gate` and `npm audit --audit-level=high` exit `0`.

---

## Epic 06 — Operations, CI & Hardening (Phase 4)

| ID | Task | Tier | Status | Dependencies | Acceptance Criteria (DoD) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TSK-06.0** (#60) | Gateway Runtime & Containerfile Plugin Wiring | Standard | done | TSK-04.5, TSK-05.3 | Wire `@mcphub/plugin-fiainvest`, `streamableHttp: true`, and plugin auth resolution into `createApp` / `createNodeGatewayServer` and `Containerfile` runtime stage. |
| **TSK-06.1** | 60-Day Inactivity Purge Worker | Standard | done | TSK-01.4 | Scheduled job (Podman/VPS timer or cron; Cloudflare Cron Trigger deferred with D1) cascading deletion for `last_activity_at < NOW() - 60 days`. |
| **TSK-06.2** (#2) | GitHub Actions CI Pipeline | Standard | done | TSK-01.1 | Automated workflow running `npm run gate` and security/SCA checks on PRs. |
| **TSK-06.3** | End-to-End Multi-Client Homologation | Complex | done | TSK-04.5, TSK-05.3 | Standalone spec `docs/architecture/multi-client-homologation.md`, prior live OAuth verification for Claude/ChatGPT/Gemini (Web & Desktop; Cursor and other harnesses excluded per PO decision), and unified Triad E2E acceptance suite `apps/mcp-gateway/test/multi-client-homologation-e2e.test.ts` with 100% V8 statement coverage. |
| **TSK-06.4** (#9) | Support SEP-2640 MCP Skills Extension | Complex | done | TSK-03.2, TSK-04.5 | Standalone spec `docs/architecture/sep-2640-mcp-skills-extension.md`; `@mcphub/core` skill contracts, SHA-256 manifest helpers & optional `IMcpPlugin.registerSkills?`; `@mcphub/gateway` Streamable HTTP `initialize` extension advertisement, `skills/list`, `skills/get`, and `skill://` `resources/read` dispatch; and `@mcphub/plugin-fiainvest` 3 `pt-BR` Agent Skills; 100% V8 coverage. |
| **TSK-06.5** (#114) | Structured `tool_call` Logging & FIA Invest Upstream Telemetry Wiring | Standard | done | TSK-03.2, TSK-08.2 | Emit sanitized structured JSON `tool_call` log events in `apps/mcp-gateway/src/mcp/streamable-http.ts` (`slug`, `tool`, `duration_ms`, `isError`, optional `upstream_status`/`upstream_path`) and wire FIA Invest `onTelemetry` to the gateway structured logger in `apps/mcp-gateway/src/node-server.ts`; 100% coverage. |
| **TSK-06.6** (#131) | Release, Version Bump & Multi-Arch Docker Image Automation | Standard | done | TSK-01.6, TSK-06.2 | Configure `release-please` (`release-please-config.json`, `.release-please-manifest.json`) for lockstep SemVer bumps across root + all 5 workspaces and add `.github/workflows/release.yml` publishing multi-arch (`linux/amd64`, `linux/arm64`) OCI images from `Containerfile` to `ghcr.io/cfassoni/mcp-hub-platform`, verified by `test/release-workflow.test.ts`. |
| **TSK-06.7** (#137) | Production Compose from Published GHCR Image & Root README | Standard | done | TSK-06.6 | Add `docker-compose.prod.yaml` running `ghcr.io/cfassoni/mcp-hub-platform:${MCPHUB_VERSION}` (required, no local build) with the same `.env`, `mcphub-data` volume, port, and container name as `docker-compose.yaml`, plus a root `README.md` covering setup, deploy, upgrade, rollback, and purge timer; contract test `test/deploy-compose.test.ts`. |

### Micro-Spec: `TSK-06.0` (#60) — Gateway Runtime & Containerfile Plugin Wiring

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Add `@mcphub/plugin-fiainvest` dependency to `apps/mcp-gateway/package.json`; derive `resolvePluginAuth` from `registry` in `createApp` (`apps/mcp-gateway/src/index.ts`) when not explicitly overridden; default `createNodeGatewayServer` (`apps/mcp-gateway/src/node-server.ts`) to `plugins: [createFiaInvestPlugin()]` (overridable via `options.plugins`) and `streamableHttp: true`; copy `plugins/fiainvest/package.json` and `plugins/fiainvest/dist` into `Containerfile` `builder` and `runtime` stages.
   - *Non-Scope:* Changing OAuth/MCP protocol logic, `fiainvest` tools/prompts/resources, or live multi-client homologation (`TSK-06.3`).
2. **Input/Output Contract:**
   - `createNodeGatewayServer({ env })` serves `GET /` with the `fiainvest` onboarding card, `GET /oauth/authorize?...&resource=.../fiainvest/mcp` with the FIA Invest login prompt, and `/:slug/mcp` via Streamable HTTP.
   - `createApp({ plugins })` automatically resolves `loginPrompt` and `validateUpstream` from registered plugins unless `resolvePluginAuth` is explicitly provided.
3. **Invariants & Failure Modes:**
   - Zero `/* v8 ignore */`; preserves fail-closed `401`/`503` behavior when no matching plugin or verifier exists.
   - `Containerfile` `builder` builds all workspaces and `runtime` includes `plugins/fiainvest/dist`.
4. **Verification Criteria:**
   - Red test in `apps/mcp-gateway/test/runtime-wiring.test.ts` fails pre-fix; post-fix `npm run build`, `npm run gate` (100% statement coverage), `npm audit --audit-level=high`, and local Docker container smoke test pass.

### Micro-Spec: `TSK-06.2` (#2) — GitHub Actions CI Pipeline

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Add `.github/workflows/ci.yml` running automated verification on PRs and pushes to `main`, plus a repository-level contract test `test/ci-workflow.test.ts` included in `vitest.config.ts`, and cross-OS LF parity (`.gitattributes` + `.prettierrc.json` `endOfLine: "auto"`).
   - *Non-Scope:* Deployment/CD pipelines, container image publishing, SAST/CodeQL setup, or unrelated backlog updates (`#10`).
2. **Input/Output Contract:**
   - Triggers on `pull_request` and `push` targeting `main`, cancels superseded runs via `concurrency`, and enforces least-privilege `contents: read`.
   - Runs on `ubuntu-latest` with Node.js `26` and npm cache, executing `npm ci`, `npm run build`, `npm run gate`, and `npm audit --audit-level=high`.
3. **Invariants & Failure Modes:**
   - Any lint, format, typecheck, `<100%` statement coverage, workspace build, or high/critical vulnerability fails the CI job with non-zero exit code.
   - Including `test/**/*.test.ts` in `vitest.config.ts` `test.include` does not alter `coverage.include` scope (`packages/*/src`, `apps/mcp-gateway/src`, `plugins/*/src`).
4. **Verification Criteria:**
   - Pre-fix `npm test` fails reproducibly on `test/ci-workflow.test.ts` while `.github/workflows/ci.yml` is absent.
   - Post-fix `npm run build` and `npm run gate` exit `0` with all suites passing and `100%` statement coverage.

### Micro-Spec: `TSK-06.1` — 60-Day Inactivity Purge Worker

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Add Web-Standards purge core (`apps/mcp-gateway/src/purge.ts`), Node.js 26 purge worker (`apps/mcp-gateway/src/purge-worker.ts`), thin CLI entrypoint (`apps/mcp-gateway/bin/purge-inactive-users.mjs`), example Podman/VPS systemd timer/service (`deploy/mcphub-purge.service`, `deploy/mcphub-purge.timer`), and `apps/mcp-gateway/test/purge.test.ts`. Reuse `USER_INACTIVITY_TTL_DAYS` parsing from `apps/mcp-gateway/src/config.ts`.
   - *Non-Scope:* Changing `SqliteStorageDriver.purgeInactiveUsers` SQL/schema, adding background timers to `node-server.ts`, or Cloudflare Workers Cron Triggers (deferred with D1 `TSK-01.5`).
2. **Input/Output Contract:**
   - `computeInactivityCutoffIso(now, ttlDays)` returns ISO-8601 UTC `now - ttlDays * 86_400_000` (validating `ttlDays >= 1` safe integer and valid `Date`); `executeInactivityPurge({ storage, ttlDays, now })` delegates to `storage.purgeInactiveUsers(cutoffIso)` and returns `{ deletedCount, cutoffIso, ttlDays, executedAtIso }`.
   - `parsePurgeWorkerConfig(env)` validates `SQLITE_PATH` and `USER_INACTIVITY_TTL_DAYS` (default `60`); `runInactivityPurgeWorker(env)` opens `SqliteStorageDriver`, runs `migrate()`, executes purge, logs sanitized JSON (`event: 'inactivity_purge_completed'`), and closes `storage` in `finally`.
3. **Invariants & Failure Modes:**
   - `apps/mcp-gateway/src/purge.ts` remains strictly Web Standards (zero `node:*`, zero `process.env`); cascading deletion removes `user_credentials`, `oauth_auth_codes`, `oauth_tokens`, and `web_sessions` for `last_activity_at < cutoffIso` while preserving boundary and active users; zero PII/secret logging; zero `/* v8 ignore */`.
4. **Verification Criteria:**
   - Red test in `apps/mcp-gateway/test/purge.test.ts` fails pre-implementation; post-implementation `npm run build`, `npm run gate` (100% statement coverage), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-06.5` (#114) — Structured `tool_call` Logging & Upstream Telemetry Wiring

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Emit structured `tool_call` log events from `tools/call` dispatch in `apps/mcp-gateway/src/mcp/streamable-http.ts`, export `McpToolCallLogEvent` / `McpToolCallLogger` in `apps/mcp-gateway/src/index.ts`, wire `createFiaInvestPlugin({ onTelemetry })` to `createUpstreamTelemetryLogger` in `apps/mcp-gateway/src/node-server.ts`, and add `apps/mcp-gateway/test/tool-call-logging.test.ts`.
   - *Non-Scope:* Metrics backends, distributed tracing, log shipping, or modifying `plugins/fiainvest`.
2. **Input/Output Contract:**
   - `McpToolCallLogEvent`: `{ ts, level: 'info' | 'warn', event: 'tool_call', slug, tool, duration_ms, isError, upstream_status?, upstream_path? }`; `StreamableHttpOptions` adds optional `onToolCall` and `now`; default logger writes JSON to `console.info` / `console.warn`.
   - `UpstreamTelemetryLogEvent` & `createUpstreamTelemetryLogger(slug, sink?)` map `UpstreamTelemetryEvent` to `{ ts, level: 'warn', event: 'upstream_telemetry', slug, telemetry_type, endpoint_path, status?, cooldown_seconds?, active_count?, queue_depth?, duration_ms? }` and wire into `createNodeGatewayServer`.
3. **Invariants & Failure Modes:**
   - Zero Secret Leakage: never log tool arguments, result payloads, error bodies/messages, tokens, session IDs, user IDs, account IDs, query params, or PII; `upstream_path` and `endpoint_path` strip origin/query/fragment; `streamable-http.ts` remains pure Web Standards with zero `/* v8 ignore */`.
4. **Verification Criteria:**
   - Red tests in `apps/mcp-gateway/test/tool-call-logging.test.ts` fail pre-implementation; post-implementation `npm run build`, `npm run gate` (100% V8 statement coverage), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-06.6` (#131) — Release, Version Bump & Multi-Arch Docker Image Automation

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Add `release-please-config.json`, `.release-please-manifest.json`, `.github/workflows/release.yml`, and contract tests in `test/release-workflow.test.ts`.
   - *Non-Scope:* Publishing packages to npm (`"private": true`), altering `Containerfile` runtime logic, or automatic deployment to VPS/Cloudflare.
2. **Input/Output Contract:**
   - `release-please-config.json` + `.release-please-manifest.json` track root `"."` (`0.1.0`, `release-type: "node"`) and sync `$.version` across all 5 workspace `package.json` files and `package-lock.json` via `extra-files` on Conventional Commits.
   - `.github/workflows/release.yml` runs on `push` to `main` (plus `workflow_dispatch` with optional `publish_docker` input): job `release-please` opens/updates the Release PR or creates the GitHub Release/tag on merge; job `docker` builds and pushes multi-arch (`linux/amd64,linux/arm64`) OCI images from `Containerfile` to `ghcr.io/cfassoni/mcp-hub-platform` with SemVer/latest/sha tags and OCI labels.
3. **Invariants & Failure Modes:**
   - Least-privilege permissions (`contents: write`, `pull-requests: write` for `release-please`; `contents: read`, `packages: write`, `attestations: write`, `id-token: write` for `docker`); zero direct push to `main` (PR-only bumps); zero hardcoded secrets (`GITHUB_TOKEN` by default, optional `RELEASE_PLEASE_TOKEN` fallback).
4. **Verification Criteria:**
   - Pre-implementation `test/release-workflow.test.ts` fails reproducibly while release files are absent; post-implementation `npm run build`, `npm run gate`, and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-06.7` (#137) — Production Compose from Published GHCR Image & Root README

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Add `docker-compose.prod.yaml`, root `README.md`, and contract test `test/deploy-compose.test.ts`.
   - *Non-Scope:* Automatic deployment to the VPS, changes to `Containerfile`, `docker-compose.yaml`, `.github/workflows/release.yml`, or `deploy/mcphub-purge.*`.
2. **Input/Output Contract:**
   - `docker-compose.prod.yaml` defines service `mcphub` with `image: ghcr.io/cfassoni/mcp-hub-platform:${MCPHUB_VERSION:?...}` (required variable, matching the `{{version}}` SemVer tag published by `release.yml`), no `build:` key, `pull_policy: missing`, `container_name: mcphub-local` (the name `deploy/mcphub-purge.service` execs into), `env_file: .env`, port `8787:8787`, volume `mcphub-data:/data` declared `external: true`, `restart: unless-stopped`, and the same bounded `json-file` logging as `docker-compose.yaml`.
   - `README.md` documents: what the hub is, local development (`npm ci`, `npm run build`, `npm run gate`), first-time host setup (`.env` from `.env.example`, master key generation, `docker volume create mcphub-data`), deploy with `MCPHUB_VERSION=<version> docker compose -f docker-compose.prod.yaml up -d`, upgrade and rollback by changing `MCPHUB_VERSION`, GHCR login when the package is private, the purge timer, and the cloudflared example.
3. **Invariants & Failure Modes:**
   - Omitting `MCPHUB_VERSION` fails `docker compose` with an explicit error instead of silently pulling `latest`; zero secrets in either file; existing `mcphub-data` volume is reused so switching from the local build keeps data.
4. **Verification Criteria:**
   - Pre-implementation `test/deploy-compose.test.ts` fails while the files are absent; post-implementation `npm run gate` and `npm audit --audit-level=high` exit `0`.

---

## Epic 07 — FIA Invest QA Remediation & Hardening (Phase 4)

> **Source & PO Decisions (2026-12-06):** Distilled from `relatorio_tecnico_de_qa_mcp_fia_invest.md` + 20 HAR captures.
> - **Dossier #1 (`[BUG-04]`):** Option A — native `0–100` delta scale (`minimum: 0, maximum: 100`), no heuristic auto-scaling.
> - **Dossier #2 (`[BUG-05]`):** Option A — authentic upstream query params only (zero `?months=` ghost param, zero client-side array slicing).
> - **Dossier #3 (`[DATA-01]`):** Strip `account_user_email` PII (`core-invariants.md §4`); keep `http://` `next`/`previous` links, `gamma_display`, and orphan `0%` UUID verbatim (`core-invariants.md §5` Won't Fix).
> - **Dossier #4 (`[BUG-R2-01]` / QA Round 2):** Option A — remove speculative `apenas_pendentes` / `status=pending` from `consultar_eventos_posicao` (live DRF probe confirmed `position_events/` only supports `ticker`, `page`, `page_size`) and document `is_applied` inspection in the tool description.

| ID | Task | Tier | Status | Dependencies | Acceptance Criteria (DoD) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TSK-04.6** (#74) | `[MCP-01]` Set `destructiveHint: false` on All Read-Only Tools | Trivial | done | TSK-04.4 | `annotations.destructiveHint: false` on all 13 tools in `plugins/fiainvest/src/tools.ts`; `docs/architecture/fiainvest-tools.md` §2.3 & tests updated; `npm run gate` green. |
| **TSK-04.7** (#75) | `[BUG-03a]` Surface Sanitized Upstream `4xx` Error Bodies | Standard | done | TSK-04.4 | `toExecutionErrorResult` surfaces bounded (`<= 1000` chars), non-HTML, `sanitizeUpstreamText`-scrubbed `sanitizedBody` on `4xx` while keeping `5xx` opaque; 100% coverage. |
| **TSK-04.8** (#76) | `[BUG-01/02]` Fix `consultar_ranking_ia` Boolean & `ticker` Filters | Standard | done | TSK-04.4 | Serializes `idiv`, `market_maker`, `ibov`, `smll` booleans to `1`/`0` and maps `ticker` -> `code` on `GET /api/plurii_ia/ranking_ia_sharpe/`; 100% coverage. |
| **TSK-04.9** (#77) | `[BUG-04]` Enforce `0–100` Delta Bounds in `consultar_monitor_opcoes` | Standard | done | TSK-04.4 | `minimum: 0`, `maximum: 100` on `lower_delta`/`upper_delta`, `maximum` enforced in `validateField`, rejects `lower_delta > upper_delta`, explicit `pt-BR` scale docs; 100% coverage. |
| **TSK-04.10** (#78) | `[BUG-05/DATA-01a]` Authentic PnL Params & Strip `account_user_email` | Standard | done | TSK-04.4 | Removes `?months=`, sends `period=monthly&period_count=meses` to `pnl_chart_data`, adds `page` (`>= 1`) to `account_*` tables, strips `account_user_email` PII; 100% coverage. |
| **TSK-04.11** (#79) | `[MCP-02]` Add `page` & `limite` Pagination Across Paginated Tools | Standard | done | TSK-04.4 | Exposes optional `page` (`>= 1`) on `consultar_notificacoes`, `consultar_historico_operacoes`, `consultar_eventos_posicao`, `consultar_ranking_ia` (+ `limite` on last two); 100% coverage. |
| **TSK-04.12** (#80) | `[BUG-03b]` `simular_estrutura_opcoes` Body, Leg Schema & Live Probe | Standard | done | TSK-04.7 | Live `@modelcontextprotocol/inspector` probe on `mcphub-local` confirms `options_list[]` DRF serializer fields (+ `communications`/`position_events` filters); fixes `amount`/`asset_ratio`/`consider_base_ticker_cost`, `items.properties`/`required`, and recursive leg validation; 100% coverage. |
| **TSK-04.13** (#81) | `[FEAT-01]` Add `consultar_posicoes_carteira` Custody Tool | Complex | done | TSK-04.4 | Standalone spec `docs/architecture/fiainvest-posicoes-carteira.md` (PO approval gate) + 14th tool using `wallets/{id}/` + `hierarchical_positions/{id}/` (wallet mode) and `simplified_list` + `current_positions` + `account_open_options_positions` (account mode); 100% coverage. |
| **TSK-04.14** (#92) | `[BUG-R2-01]` Remove Speculative `apenas_pendentes` Filter in `consultar_eventos_posicao` | Standard | done | TSK-04.11 | Remove `apenas_pendentes` & `status=pending` per PO Dossier #4 (Option A), document `is_applied` inspection in tool description, update `docs/architecture/fiainvest-tools.md` §3.10 & tests; 100% coverage. |
| **TSK-04.15** (#112) | Remove `default: 1` from `page` in `consultar_posicoes_carteira` | Standard | done | TSK-04.13 | Remove `default: 1` on `page` in `consultar_posicoes_carteira.inputSchema` only, preserve strict `nome_carteira` vs `page`/`limite` mutual-exclusion validation, update `docs/architecture/fiainvest-posicoes-carteira.md` & tests; 100% coverage. |
| **TSK-04.16** (#115) | Expose `status` and `date` Filters in `consultar_ranking_ia` | Standard | done | TSK-04.15 | Add optional pass-through `status` (`MID_DAY` \| `OPEN`) and `date` (`YYYY-MM-DD`) inputs to `consultar_ranking_ia` with `pt-BR` descriptions, live upstream probe verification, updated `docs/architecture/fiainvest-tools.md` §3.4, and 100% coverage. |
| **TSK-04.17** (#113) | Align FIA Invest Tool Descriptions with Upstream Scope & Pagination | Standard | done | TSK-04.16 | Reword `pt-BR` descriptions for `obter_acoes_a_realizar`, `consultar_notificacoes`, `consultar_ranking_ia`, `consultar_pnl_e_renda`, and pagination guidance across all 6 paginated tools without altering request params or response payloads; update architecture docs & tests; 100% coverage. |
| **TSK-04.18** (#116) | Strip Internal Numeric `pricing_account_source` Identifiers from Tool Responses | Standard | done | TSK-04.17 | Recursively strip `pricing_account_source` and `*_pricing_account_source` keys when value is purely numeric (`/^\d+$/` or non-negative integer) across all FIA Invest tool responses while preserving textual markers (`"Black-Scholes"`, `"yfinance"`, `"B3 close price"`), add fixtures covering both shapes, update `docs/architecture/fiainvest-tools.md` §4.2 & tests; 100% coverage. |
| **TSK-04.19** (#123) | Strip `account_user_email` Recursively from Every Tool Response | Standard | done | TSK-04.18 | Extend `toPassThroughResult` recursive sanitizer in `plugins/fiainvest/src/tools.ts` to drop every key named `account_user_email` at any depth across all 14 tools, remove redundant `omitAccountUserEmail`/`stripAccountUserEmail` helpers, update `docs/architecture/fiainvest-tools.md` & tests; 100% coverage. |
| **TSK-04.21** (#124) | Replace Non-Authentic Wallet-Mode Fixtures with Real Upstream Shape | Standard | done | TSK-04.13 | Rewrite `wallet-detail.json` and `hierarchical-positions.json` with authentic upstream key structure and type quirks using synthetic data only (`PETR4`, `ITUB4`, `Carteira Demo`), document observed 3x position duplication in `docs/architecture/fiainvest-posicoes-carteira.md`, and add shape assertions in `tools.test.ts`; zero `src/` changes. |
| **TSK-04.20** (#125) | Document `OPEN` Publication Window in `consultar_ranking_ia` | Standard | done | TSK-04.17 | Append `pt-BR` guidance on the next-business-day `OPEN` publication window to `consultar_ranking_ia.description` and `status.description`, mirror in `docs/architecture/fiainvest-tools.md` §3.4, and add description tests; zero query/runtime behavior changes. |
| **TSK-04.22** (#126) | State Upstream Value Fidelity in Every Tool Description | Standard | done | TSK-04.20 | Export `UPSTREAM_FIDELITY_NOTICE` in `plugins/fiainvest/src/tools.ts`, append it once to all 14 tool descriptions in `createFiaInvestTools`, document in `docs/architecture/fiainvest-tools.md` §4.3 (`core-invariants.md` §5), and add per-tool description tests; zero output changes. |

### Micro-Spec: `TSK-04.7` (#75) — Surface Sanitized Upstream `4xx` Error Bodies

1. **Scope & Explicit Non-Scope:** *Scope:* Update `toExecutionErrorResult` in `plugins/fiainvest/src/tools.ts`, `docs/architecture/fiainvest-tools.md` §4.2, and `plugins/fiainvest/test/tools.test.ts`. *Non-Scope:* `FiaInvestClient` (`client.ts`), `5xx` error bodies, or HTML error pages.
2. **Input/Output Contract:** When `error instanceof UpstreamClientError`, `error.status >= 400 && error.status < 500`, and `error.sanitizedBody` is non-empty and not HTML (`!/^\s*<(?:!doctype|html)\b/i.test(body)`), return `${sanitizeUpstreamText(error.message)} — ${detail}` where `detail = sanitizeUpstreamText(body.trim())` truncated to `1000` chars (`+ '...'`).
3. **Invariants & Failure Modes:** Never leak secrets/JWTs (`sanitizeUpstreamText` applied), HTML pages, `5xx` upstream bodies, or non-`UpstreamClientError` stack traces.
4. **Verification Criteria:** Red test in `tools.test.ts` covers JSON `400` surfacing, secret redaction, `>1000` char truncation, HTML `404` suppression, and `500` suppression; `npm run build` and `npm run gate` exit `0`.

### Micro-Spec: `TSK-04.8` (#76) — Fix `consultar_ranking_ia` Boolean & `ticker` Filters

1. **Scope & Explicit Non-Scope:** *Scope:* Query serialization in `consultar_ranking_ia` (`plugins/fiainvest/src/tools.ts`), `docs/architecture/fiainvest-tools.md` §3.4, and `tools.test.ts`. *Non-Scope:* Pagination (`TSK-04.11`) or new filters (`ibxx`, `status`, `date`).
2. **Input/Output Contract:** Keep MCP `inputSchema` boolean types for `idiv`, `market_maker`, `ibov`, `smll`; serialize defined booleans as `1` or `0` in `FiaInvestQueryParams`; map trimmed `ticker` to `code` (`{ code: ticker }`).
3. **Invariants & Failure Modes:** Undefined parameters are omitted; empty/whitespace `ticker` fails `minLength: 1` validation before upstream call.
4. **Verification Criteria:** Red test asserts exact query string `?idiv=1&market_maker=1&ibov=0&smll=0&code=VALE3`; `npm run build` and `npm run gate` exit `0`.

### Micro-Spec: `TSK-04.9` (#77) — Enforce `0–100` Delta Bounds in `consultar_monitor_opcoes`

1. **Scope & Explicit Non-Scope:** *Scope:* `lower_delta`/`upper_delta` schema + cross-field validation in `plugins/fiainvest/src/tools.ts`, `docs/architecture/fiainvest-tools.md` §3.6 & §4.1, and `tools.test.ts`. *Non-Scope:* Heuristic `<= 1` scaling (explicitly rejected by PO Decision Dossier #1).
2. **Input/Output Contract:** Set `minimum: 0`, `maximum: 100` on `lower_delta` and `upper_delta` with `pt-BR` descriptions explaining percentage-point scale (`20` = `0.20`, `60` = `0.60`) vs decimal response `delta`; enforce `schema.maximum` for `type: 'number'` in `validateField`; reject `lower_delta > upper_delta` with `isError: true`.
3. **Invariants & Failure Modes:** Low-delta queries (`0.5`–`1`) pass through unchanged; out-of-range or inverted bounds fail locally with zero upstream requests.
4. **Verification Criteria:** Red test covers `0.5`–`1` pass-through, `< 0` / `> 100` rejection, and `lower_delta > upper_delta` rejection; `npm run build` and `npm run gate` exit `0`.

### Micro-Spec: `TSK-04.10` (#78) — Authentic PnL Params & Strip `account_user_email`

1. **Scope & Explicit Non-Scope:** *Scope:* `consultar_pnl_e_renda` query mapping and PII scrubbing in `plugins/fiainvest/src/tools.ts`, `docs/architecture/fiainvest-tools.md` §3.8 & §4.2, `plugins/fiainvest/test/fixtures/{account-daily,account-monthly,account-yearly,pnl-chart-data}.json`, and `tools.test.ts`. *Non-Scope:* Client-side slicing of `monthly_income_chart_data` (rejected by PO Decision Dossier #2).
2. **Input/Output Contract:** Remove `?months=` from all `/api/pnl/*` requests; pass `{ period: 'monthly', period_count: meses }` to `/api/pnl/pnl_chart_data/`; add optional `page` (`integer`, `minimum: 1`) forwarded to `/api/pnl/account_*` table endpoints; strip `account_user_email` from `account_daily`, `account_monthly`, and `account_yearly` records; clarify `pt-BR` descriptions (`meses` applies to `pnl_chart_data`, `account_proportional_income` is monthly `%`).
3. **Invariants & Failure Modes:** Zero mutation of numeric values; `account_user_email` never appears in `content[0].text` or `structuredContent`.
4. **Verification Criteria:** Red test asserts authentic query params, `page` forwarding, and absence of `account_user_email`; `npm run build` and `npm run gate` exit `0`.

### Micro-Spec: `TSK-04.11` (#79) — Add `page` & `limite` Pagination Across Paginated Tools

1. **Scope & Explicit Non-Scope:** *Scope:* Pagination parameters in `consultar_notificacoes`, `consultar_historico_operacoes`, `consultar_eventos_posicao`, and `consultar_ranking_ia` (`plugins/fiainvest/src/tools.ts`), `docs/architecture/fiainvest-tools.md`, and `tools.test.ts`. *Non-Scope:* Rewriting `http://` DRF `next`/`previous` URLs (kept verbatim per PO Decision Dossier #3).
2. **Input/Output Contract:** Add optional `page` (`integer`, `minimum: 1`, default `1`) forwarded when defined to all 4 tools; add optional `limite` (`integer`, `minimum: 1`, `maximum: 100` -> `page_size`) to `consultar_eventos_posicao` and `consultar_ranking_ia`.
3. **Invariants & Failure Modes:** `page < 1`, `limite < 1`/`> 100`, or non-integers fail validation (`isError: true`) with zero upstream requests.
4. **Verification Criteria:** Red test covers `page=2`, `limite=50`, and invalid `page=0`; `npm run build` and `npm run gate` exit `0`.

### Micro-Spec: `TSK-04.12` (#80) — `simular_estrutura_opcoes` Body, Leg Schema & Live Probe

1. **Scope & Explicit Non-Scope:** *Scope:* Live `@modelcontextprotocol/inspector` probe on `mcphub-local` (confirming `options_list[]` DRF serializer fields + `communications` `type=all` & `position_events`/`stock_operations` filter behavior), updating `simular_estrutura_opcoes` (`plugins/fiainvest/src/tools.ts`), recursive object-array validation in `validateField`, `plugins/fiainvest/test/fixtures/option-strategy-builder.json`, `docs/architecture/fiainvest-tools.md`, and `tools.test.ts`. *Non-Scope:* Unrelated filter bugs (file separate issue if discovered).
2. **Input/Output Contract:** Align request body with HAR (`amount`, `asset_ratio`, `consider_base_ticker_cost`, plus verified `options_list[]` leg properties/required keys and `expiration_date` if accepted); `validateField` validates each `options_list[i]` via `validateArgs` when `schema.items.properties` is defined.
3. **Invariants & Failure Modes:** Malformed legs fail locally (`Argumentos inválidos: options_list[i]: ...`) with zero upstream calls.
4. **Verification Criteria:** Red test covers full schema exposure, valid simulation body, and invalid leg rejection; `npm run build` and `npm run gate` exit `0`.

### Micro-Spec: `TSK-04.14` (#92) — Remove Speculative `apenas_pendentes` Filter in `consultar_eventos_posicao`

1. **Scope & Explicit Non-Scope:** *Scope:* `consultar_eventos_posicao` schema, description, and query builder in `plugins/fiainvest/src/tools.ts`, `docs/architecture/fiainvest-tools.md` §3.10, `plugins/fiainvest/test/fixtures/position-events.json`, and `plugins/fiainvest/test/tools.test.ts`. *Non-Scope:* Client-side filtering of `results` (rejected by PO Dossier #4), `consultar_posicoes_carteira` wallet payload structure, `http://` pagination links, or upstream float precision.
2. **Input/Output Contract:** Remove `apenas_pendentes` from `consultar_eventos_posicao.inputSchema.properties` (leaving `ticker`, `page`, `limite`) and remove `status: 'pending'` from the upstream query string. Update `description` (`pt-BR`) to clarify that the upstream endpoint does not filter server-side by pending status and clients should inspect `is_applied` (`false` = pendente, `true` = aplicado/liquidado).
3. **Invariants & Failure Modes:** Only authentic DRF query parameters (`ticker`, `page`, `page_size`) are sent to `/api/wallet/position_events/`; `additionalProperties: false` rejects unknown arguments including `apenas_pendentes`.
4. **Verification Criteria:** Pre-fix red test in `tools.test.ts` fails reproducibly while `apenas_pendentes` / `status=pending` remains; post-fix `npm run build`, `npm run gate` (100% V8 statement coverage), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-04.15` (#112) — Remove `page` Default in `consultar_posicoes_carteira`

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Remove `default: 1` from `consultar_posicoes_carteira.inputSchema.properties.page` in `plugins/fiainvest/src/tools.ts`, `docs/architecture/fiainvest-posicoes-carteira.md`, and `plugins/fiainvest/test/tools.test.ts`.
   - *Non-Scope:* `PAGE_SCHEMA` used by other paginated tools, strict `nome_carteira` vs `page`/`limite` mutual-exclusion `validate` hook, and upstream payloads.
2. **Input/Output Contract:**
   - `consultar_posicoes_carteira.inputSchema.properties.page` exposes `{ type: 'integer', minimum: 1, description: ... }` with NO `default`.
   - `{ nome_carteira }` succeeds in wallet mode; `{ nome_carteira, page }` still returns `isError: true` (`page e limite só se aplicam ao modo consolidado (sem nome_carteira)`).
3. **Invariants & Failure Modes:**
   - Other paginated tools (`consultar_notificacoes`, `consultar_ranking_ia`, `consultar_eventos_posicao`, `consultar_historico_operacoes`) keep `default: 1` from `PAGE_SCHEMA`; zero `/* v8 ignore */`.
4. **Verification Criteria:**
   - Red test in `plugins/fiainvest/test/tools.test.ts` fails pre-fix; post-fix `npm run build`, `npm run gate` (100% V8 statement coverage), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-04.16` (#115) — Expose `status` and `date` Filters in `consultar_ranking_ia`

1. **Scope & Explicit Non-Scope:**
   - *Scope:* `consultar_ranking_ia` schema and query builder in `plugins/fiainvest/src/tools.ts`, `docs/architecture/fiainvest-tools.md` §3.4, and `plugins/fiainvest/test/tools.test.ts`.
   - *Non-Scope:* `cluster`/`ibxx`/`codes` filters, synthetic default for `status` or `date`, client-side deduplication/reordering, or broader description alignment tracked in `#113`.
2. **Input/Output Contract:**
   - Optional `status` (`type: 'string'`, `enum: ['MID_DAY', 'OPEN']`) forwarded verbatim as `status`; optional `date` (`type: 'string'`, `pattern: '^\\d{4}-\\d{2}-\\d{2}$'`) forwarded verbatim as `date`. Omitting both keeps the upstream query unchanged.
3. **Invariants & Failure Modes:**
   - Invalid `status` values and non-`YYYY-MM-DD` `date` values fail local validation (`isError: true`) with zero upstream calls; zero `/* v8 ignore */`.
4. **Verification Criteria:**
   - Red tests first in `plugins/fiainvest/test/tools.test.ts`, live upstream probe confirmed on `GET /api/plurii_ia/ranking_ia_sharpe/`, `npm run build`, `npm run gate` (100% V8 statement coverage), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-04.17` (#113) — Align Tool Descriptions with Upstream Scope & Pagination

1. **Scope & Explicit Non-Scope:**
   - *Scope:* `pt-BR` tool and `page`/filter descriptions in `plugins/fiainvest/src/tools.ts`, `docs/architecture/fiainvest-tools.md`, `docs/architecture/fiainvest-posicoes-carteira.md`, and `plugins/fiainvest/test/tools.test.ts`.
   - *Non-Scope:* Request parameter names/types/defaults, response payload transformations, rewriting DRF `next` URLs, or swallowing upstream `404`.
2. **Input/Output Contract:**
   - `obter_acoes_a_realizar` describes the per-ticker `"Ações a serem executadas"` list and points to `consultar_sugestoes_aporte` / `consultar_alocacao_carteiras`; `consultar_notificacoes` drops hardcoded `>= 80%`; `consultar_ranking_ia` documents `MID_DAY` vs `OPEN` per `date`; `consultar_pnl_e_renda` clarifies `meses` applies only to `pnl_chart_data` and `anual` `renda` maps to `account_monthly_income`; all 6 paginated tools' `page` descriptions instruct stopping at `next === null` and never dereferencing `next`.
3. **Invariants & Failure Modes:**
   - Zero request/response behavioral changes; zero `/* v8 ignore */`.
4. **Verification Criteria:**
   - Red description tests first in `plugins/fiainvest/test/tools.test.ts`; `npm run build`, `npm run gate` (100% V8 statement coverage), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-04.18` (#116) — Strip Internal Numeric `pricing_account_source` Identifiers

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Recursive sanitization in `toPassThroughResult` (`plugins/fiainvest/src/tools.ts`), `docs/architecture/fiainvest-tools.md` §4.2, new offline fixtures (`plugins/fiainvest/test/fixtures/options-monitor-pricing-sources.json`, `plugins/fiainvest/test/fixtures/positions-pricing-sources.json`), and `plugins/fiainvest/test/tools.test.ts`.
   - *Non-Scope:* Modifying existing fixtures, renaming/replacing the field, synthesizing a `"market"` marker, or altering any other keys/values.
2. **Input/Output Contract:**
   - For every FIA Invest tool response (both `content[0].text` and `structuredContent`), recursively strip any key equal to `pricing_account_source` or ending in `_pricing_account_source` when its value is purely numeric (`/^\d+$/` string or non-negative integer number); retain all textual markers (`"Black-Scholes"`, `"yfinance"`, `"B3 close price"`, etc.) and `null` verbatim.
3. **Invariants & Failure Modes:**
   - Exact property ordering, numeric values, and unrelated fields remain byte-for-byte identical to upstream; zero `/* v8 ignore */`.
4. **Verification Criteria:**
   - Red tests first in `plugins/fiainvest/test/tools.test.ts`; `npm run build`, `npm run gate` (100% V8 statement coverage), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-04.19` (#123) — Strip `account_user_email` Recursively from Every Tool Response

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Recursive sanitization in `toPassThroughResult` (`plugins/fiainvest/src/tools.ts`), removal of redundant `omitAccountUserEmail` / `stripAccountUserEmail` helpers and their call site in `consultar_pnl_e_renda`, `docs/architecture/fiainvest-tools.md` §3.8, and `plugins/fiainvest/test/tools.test.ts`.
   - *Non-Scope:* Stripping any other field (names, UUIDs, `account`, `user`, timestamps), changing values, or adding allowlists/DTOs.
2. **Input/Output Contract:**
   - For every FIA Invest tool response (all 14 tools, both `content[0].text` and `structuredContent`), recursively drop every key named `account_user_email` at any depth (objects, arrays, nested envelopes) in a single recursive pass alongside `pricing_account_source` stripping.
3. **Invariants & Failure Modes:**
   - All other keys, values, numeric precision, and ordering stay byte-for-byte identical to upstream; `account_user_email` never appears in `content[0].text` or `structuredContent` of any tool; existing `pricing_account_source` stripping behavior remains unchanged; zero `/* v8 ignore */`.
4. **Verification Criteria:**
   - Red tests first in `plugins/fiainvest/test/tools.test.ts` covering `consultar_pnl_e_renda` (`tipo: 'renda'`) and nested `account_user_email` in another tool; `npm run build`, `npm run gate` (100% V8 statement coverage), `apps/mcp-gateway/test/fiainvest-resilience-e2e.test.ts`, and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-04.21` (#124) — Replace Non-Authentic Wallet-Mode Fixtures with Real Upstream Shape

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Rewrite `plugins/fiainvest/test/fixtures/wallet-detail.json` and `plugins/fiainvest/test/fixtures/hierarchical-positions.json` with authentic upstream key structure and type quirks (synthetic data only), add an observed-shape note in `docs/architecture/fiainvest-posicoes-carteira.md`, and add shape assertions in `plugins/fiainvest/test/tools.test.ts`.
   - *Non-Scope:* Any change to `plugins/fiainvest/src/` or to which upstream endpoints wallet mode calls.
2. **Input/Output Contract:**
   - `wallet-detail.json` matches `{ id, name, code, percentage_targeted, is_active, wallet_details, wallet_parameters, wallet_actions, positions, strategies, wallet_automation_algorithm }`.
   - `hierarchical-positions.json` matches `{ count, page_count, results: [Position & { children: Position[] }] }` (preserving `page_count: 0` while `count > 0`, string vs number `ml_percentile` quirks, and shared position `id`s across `positions[]`, `strategies[].primary_position`, and `hierarchical_positions.results[]`).
3. **Invariants & Failure Modes:**
   - Synthetic data only: `PETR4` and `ITUB4` (`item_type: "STOCK"`, `option_*` fields `null`, `children: []`), fake UUIDs (`00000000-0000-4000-8000-00000000000N`), wallet `"Carteira Demo"` (`"DEMO"`), round made-up numbers. Zero `src/` changes.
4. **Verification Criteria:**
   - Shape assertions in `plugins/fiainvest/test/tools.test.ts` pass; `npm run build`, `npm run gate`, and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-04.20` (#125) — Document `OPEN` Publication Window in `consultar_ranking_ia`

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Update `description` and `inputSchema.properties.status.description` of `consultar_ranking_ia` in `plugins/fiainvest/src/tools.ts`, mirror in `docs/architecture/fiainvest-tools.md` §3.4, and add description assertions in `plugins/fiainvest/test/tools.test.ts`.
   - *Non-Scope:* Any change to the upstream query built in `run`, new parameters, fallback logic, or other tools.
2. **Input/Output Contract:**
   - `consultar_ranking_ia.description` appends a concise `pt-BR` sentence explaining that the `OPEN` calculation for a date is published only early on the next business day, so `status="OPEN"` without `date` may return an empty list until then (in which case repeat with `date` set to the previous trading day).
   - `status.description` preserves enum semantics and adds that `OPEN` for a date is published early on the next business day.
3. **Invariants & Failure Modes:**
   - Query parameters and runtime execution remain identical; zero invented guarantees (use "pode", not "sempre").
4. **Verification Criteria:**
   - Red description test first in `plugins/fiainvest/test/tools.test.ts`; `npm run build`, `npm run gate`, and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-04.22` (#126) — State Upstream Value Fidelity in Every Tool Description

1. **Scope & Explicit Non-Scope:**
   - *Scope:* Export `UPSTREAM_FIDELITY_NOTICE` next to `PAGINATION_GUIDANCE` in `plugins/fiainvest/src/tools.ts`, append it in `createFiaInvestTools` as `` `${spec.description} ${UPSTREAM_FIDELITY_NOTICE}` ``, document in `docs/architecture/fiainvest-tools.md` §4.3, and add per-tool description assertions in `plugins/fiainvest/test/tools.test.ts`.
   - *Non-Scope:* `annotations.title`, `title`, input schemas, resources, prompts, skills, gateway `InitializeResult.instructions`, or any value normalization.
2. **Input/Output Contract:**
   - Every tool returned by `createFiaInvestTools` has `description` ending with `UPSTREAM_FIDELITY_NOTICE` (after one space), occurring exactly once.
3. **Invariants & Failure Modes:**
   - All tool outputs remain byte-for-byte identical to upstream; original `TOOL_SPECS` description text remains first and unchanged.
4. **Verification Criteria:**
   - Red test first in `plugins/fiainvest/test/tools.test.ts` asserting `endsWith(UPSTREAM_FIDELITY_NOTICE)` and single occurrence for all 14 tools; `npm run build`, `npm run gate` (100% statement coverage), and `npm audit --audit-level=high` exit `0`.

---

## Epic 08 — Upstream Protection, Concurrency & Transport Resilience (Phase 4)

> **Source & PO Decisions (2026-12-06):** Distilled from QA technical spec (`especifica_o_tecnica_protecaoo_de_upstream_e_concorrencia_mcp_fia_invest.md`) and codebase root-cause audit (`#94`, `docs/architecture/fiainvest-upstream-resilience.md`).
> - **Timeout Invariant:** Keep `30_000 ms` minimum per upstream attempt inside the semaphore slot (`docs/rules/core-invariants.md §5`), while queued waiters abort immediately on `callerSignal`.
> - **Market TTL Default:** Default `FIA_UPSTREAM_MARKET_TTL_MS=15000` (`15s`) for `consultar_monitor_opcoes` and `simular_estrutura_opcoes`, configurable to `0` for strict real-time.

| ID | Task | Tier | Status | Dependencies | Acceptance Criteria (DoD) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **TSK-08.1** (#95) | Harden Streamable HTTP Concurrency, SSE Flushing & Session Stability | Complex | done | #94 | Guard `res.headersSent`/`res.writableEnded` in `node-server.ts`, propagate `AbortController` on disconnect, call `res.flushHeaders()` + `res.setTimeout(0)` + `sseKeepaliveMs: 25_000`, wrap plugin dispatch in sanitized JSON-RPC `-32603`/`isError` boundaries, and run non-`initialize` batch items concurrently; 100% coverage. |
| **TSK-08.2** (#96) | Upstream Concurrency Semaphore, Jitter Rate Shaping, Circuit Breaker & Header Hygiene | Complex | done | #94 | Pure Web-Standards `UpstreamOriginGuard` (`MAX_CONCURRENCY=1`, jitter `150..400ms`, `429` `Retry-After`/`60s` + `3x 5xx` `30s` origin circuits), `TenantAuthCircuitBreaker` (`120s` on `403`/persistent `401`), no-retry `400`/`403`/`404`/`422`, web header hygiene, and zero-secret telemetry; 100% coverage. |
| **TSK-08.3** (#97) | Per-Tenant Shared Runtime Pool & Hardened Single-Flight JWT Refresh | Complex | done | TSK-08.2 | Bounded LRU `TenantRuntime` pool (`maxTenants = 200` keyed by `ctx.userId`) in `plugin.ts` sharing `FiaInvestClient` + `FiaInvestDiscovery` per tenant, proactive JWT `exp` (`30s` skew, `#68` empty-refresh safe) + caller-isolated single-flight refresh, token-generation guard, max-1 `401` retry, and `syncVaultTokens`; 100% coverage. |
| **TSK-08.4** (#98) | Per-Tenant In-Flight Request Coalescing & Endpoint-Tiered LRU TTL Cache | Standard | done | TSK-08.3 | Pure Web-Standards `plugins/fiainvest/src/cache.ts` with canonical keys, caller-isolated in-flight coalescing, and `200`-entry LRU cache (`300s`/`45s`/`15s` default tiers, HTTP `200 OK` only, `structuredClone`, auth bypass, internal `bypassCache` for `forceRefresh`); 100% coverage. |
| **TSK-08.5** (#99) | End-to-End Concurrency, Pass-Through Fidelity & QA Acceptance Suite | Standard | done | TSK-08.1, TSK-08.4 | Integrated gateway-to-plugin suite (`apps/mcp-gateway/test/fiainvest-resilience-e2e.test.ts`) verifying all 6 QA Spec §7 criteria, 14-tool pass-through fidelity, and multi-tenant isolation, plus `docs/log.md` milestone entry. |

### Micro-Spec: `TSK-08.4` (#98) — Per-Tenant In-Flight Request Coalescing & Endpoint-Tiered LRU TTL Cache

1. **Scope & Explicit Non-Scope:** *Scope:* New pure Web-Standards `plugins/fiainvest/src/cache.ts`, integration into `FiaInvestClient` (`plugins/fiainvest/src/client.ts`), internal `bypassCache` support in `FiaInvestDiscovery` (`plugins/fiainvest/src/discovery.ts`), barrel exports (`plugins/fiainvest/src/index.ts`), and `plugins/fiainvest/test/cache.test.ts`. *Non-Scope:* Exposing cache-bypass parameters on MCP tools, mutating/filtering upstream payloads, or caching `/api/auth/*` or non-`200` responses.
2. **Input/Output Contract:**
   - `buildRequestCacheKey(method, path, query?, body?)` normalizes `path`, sorts query params lexicographically (`key`, `value`) for `GET`, appends recursively sorted JSON body for `POST /api/options_income/option_strategy_builder/`, and returns `null` for `/api/auth/*` and other `POST` paths.
   - `resolveEndpointTtlMs(method, path, marketTtlMs)` returns `300_000` (low-volatility/historical), `45_000` (account/wallet state), `marketTtlMs` (`15_000` default for `options_monitor_builder` & `option_strategy_builder`), or `0` (bypass).
   - `createLruTtlCache(options?)` (`maxEntries = 200`) caches HTTP `200 OK` payloads only and returns `structuredClone(value)` on hit; `InFlightCoalescer` shares 1 upstream `Promise` across identical concurrent callers with caller-signal abort isolation.
3. **Invariants & Failure Modes:** Zero `node:*`, zero `process.env`, zero `Buffer`, zero `/* v8 ignore */`; one caller aborting `callerSignal` throws `UpstreamClientError(499)` locally without cancelling siblings or evicting the shared flight; errors are never cached.
4. **Verification Criteria:** Pre-implementation red test (`plugins/fiainvest/test/cache.test.ts`) fails reproducibly; post-implementation `npm run build`, `npm run gate` (100% V8 statement coverage), and `npm audit --audit-level=high` exit `0`.

### Micro-Spec: `TSK-08.5` (#99) — End-to-End Concurrency, Pass-Through Fidelity & QA Acceptance Suite

1. **Scope & Explicit Non-Scope:** *Scope:* New integration suite `apps/mcp-gateway/test/fiainvest-resilience-e2e.test.ts` exercising `createApp` + `createStreamableHttpHandler` + `createFiaInvestPlugin` against offline DRF fixtures, plus Epic 08 completion entry in `docs/log.md`. *Non-Scope:* Live network calls to `fiainvest.com` or changes to MCP tool schemas.
2. **Input/Output Contract:** Tests verify: (a) 5 parallel tools on one `mcp-session-id` return `200` without session drop, (b) telemetry confirms `<= MAX_CONCURRENCY` + jitter pacing, (c) 2 identical parallel and within-TTL calls execute `1` upstream fetch, (d) expired JWT under 5 parallel calls executes `1` refresh and persists rotated tokens, (e) HTTP `429` (`Retry-After`) trips circuit breaker fail-fast, (f) all 14 tool payloads match raw upstream fixtures (preserving `account_user_email` PII stripping), and (g) Tenant A state never leaks to or blocks Tenant B.
3. **Invariants & Failure Modes:** Deterministic fake clock/sleep/fetch injection (zero flaky wall-clock sleeps); zero `/* v8 ignore */`.
4. **Verification Criteria:** `apps/mcp-gateway/test/fiainvest-resilience-e2e.test.ts`, `npm run build`, `npm run gate` (100% V8 statement coverage), and `npm audit --audit-level=high` exit `0`.
