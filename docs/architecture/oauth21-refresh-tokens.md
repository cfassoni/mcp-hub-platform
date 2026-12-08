# Architecture & Security Specification: OAuth 2.1 Refresh Tokens with Rotation (`TSK-02.9` / #108)

- **Task:** `TSK-02.9` (GitHub Issue `#108`)
- **Tier:** Complex (`AGENTS.md §0`)
- **Status:** Accepted (Approved by PO on 2026-12-08)
- **Target Workspaces:** `packages/mcp-core` (`@mcphub/core`), `packages/storage-sqlite` (`@mcphub/storage-sqlite`), `apps/mcp-gateway` (`@mcphub/gateway`)
- **Canonical Standards & References:**
  - `AGENTS.md` (Protocol Fidelity, Isomorphic Runtime Portability, Security & Error Handling)
  - `docs/rules/core-invariants.md` §§1–4, 6
  - `docs/architecture/mcp-core-contracts.md` (`IsoUtcTimestamp`, `OAuthTokenRecord`, `IssueAccessTokenInput`, `IStorageDriver`, `assertValidPluginSlug`, `isValidPluginSlug`)
  - `docs/architecture/oauth21-pkce-handshake.md` (`POST /oauth/token`, `ACCESS_TOKEN_TTL_SECONDS`, `TOKEN_MAX_PAYLOAD_BYTES`, `OAuthTokenErrorCode`, `OAuthHandshakeRoutesOptions`, `resolveResourcePluginSlug`, `generateOpaqueToken`, `hashOpaqueToken`)
  - `tsconfig.base.json` (`strict`, `noUncheckedIndexedAccess`, `noImplicitOverride`, `isolatedModules`, `verbatimModuleSyntax`, `NodeNext` ESM)
  - `eslint.config.js` (`typescript-eslint` recommended — zero `any`, zero `{}` empty object types)
  - [OAuth 2.1 (`draft-ietf-oauth-v2-1`) §4.3.1 / §6](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1)
  - [RFC 8414 — OAuth 2.0 Authorization Server Metadata](https://datatracker.ietf.org/doc/html/rfc8414)
  - [RFC 7591 — OAuth 2.0 Dynamic Client Registration Protocol](https://datatracker.ietf.org/doc/html/rfc7591)
  - [RFC 8707 — Resource Indicators for OAuth 2.0](https://datatracker.ietf.org/doc/html/rfc8707)
  - [RFC 6749 — The OAuth 2.0 Authorization Framework](https://datatracker.ietf.org/doc/html/rfc6749) (§3.3 Scope, §5.2 Token Error Response)

---

## 1. Scope & Explicit Non-Scope

### 1.1 Scope

Defines hash-only OAuth 2.1 `refresh_token` issuance, atomic single-use rotation, and reuse-triggered family/session revocation across `@mcphub/core`, `@mcphub/storage-sqlite`, and `@mcphub/gateway`, preserving the 1-hour `access_token` TTL (`ACCESS_TOKEN_TTL_SECONDS = 3600`) while enabling silent access renewal across all three Universal Client Triad families (`static`, `cimd`, `dcr`), including already-registered DCR clients (`dcr_*`):

1. **Core Persistence Contracts (`packages/mcp-core`):**
   - Adds `OAuthRefreshTokenRecord`, `IssueTokenGrantInput`, `IssuedTokenGrant`, `RotateRefreshTokenInput`, and `RotateRefreshTokenResult` to `packages/mcp-core/src/contracts/storage.ts` and re-exports them from `packages/mcp-core/src/index.ts`.
   - Extends `IStorageDriver` with `issueTokenGrant` and `rotateRefreshToken` (bringing `IStorageDriver` from 20 to 22 async methods), updates `revokeClientTokens` semantics to revoke active unused refresh tokens atomically alongside active access tokens, and preserves `issueAccessToken` untouched.
2. **SQLite Schema Migration & Driver (`packages/storage-sqlite`):**
   - Adds idempotent `CREATE TABLE IF NOT EXISTS oauth_refresh_tokens` DDL with `ON DELETE CASCADE` on `users(id)` and two partial indexes in `packages/storage-sqlite/src/sqlite-storage-driver.ts`.
   - Implements transactional `issueTokenGrant`, `rotateRefreshToken`, and dual-table `revokeClientTokens` using `BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK` and 100% parameterized queries.
3. **Gateway Discovery, DCR, Handshake & Exports (`apps/mcp-gateway`):**
   - Advertises `['authorization_code', 'refresh_token']` in `grant_types_supported` (`apps/mcp-gateway/src/oauth/discovery.ts`).
   - Preserves `'refresh_token'` in `validateGrantTypes` (`apps/mcp-gateway/src/oauth/dcr.ts`) when requested during RFC 7591 registration while keeping `['authorization_code']` as the omitted default.
   - Issues rotating refresh tokens on `grant_type=authorization_code` and implements `grant_type=refresh_token` with rotation, scope narrowing/escalation checks, resource verification, and reuse-triggered revocation + sanitized `console.warn` telemetry in `apps/mcp-gateway/src/oauth/handshake.ts`.
   - Re-exports new handshake constants in `apps/mcp-gateway/src/index.ts`.

### 1.2 Explicit Non-Scope

- Extending `ACCESS_TOKEN_TTL_SECONDS` beyond `3600` (1 hour).
- RFC 7662 token introspection endpoint (`/oauth/introspect`).
- RFC 7009 token revocation endpoint (`/oauth/revoke`).
- Confidential `client_secret` authentication (`client_secret_post` or `client_secret_basic` with non-empty secrets).
- Cloudflare Workers D1 driver implementation (`TSK-01.5`, deferred to Post-MVP; `IStorageDriver` extensions and SQL remain D1-portable).
- Modifications to `apps/mcp-gateway/src/purge.ts` (`TSK-06.1` already delegates to `purgeInactiveUsers`, which cascades to `oauth_refresh_tokens` automatically via `ON DELETE CASCADE`).
- Modifications to `OAuthClientRecord` or the `oauth_clients` schema (pre-existing `dcr_*` clients remain valid without re-registration).
- Removing or changing `IStorageDriver.issueAccessToken` (preserved intact for backwards compatibility).
- Adding third-party runtime dependencies (`package.json` manifests add zero new dependencies).

---

## 2. `@mcphub/core` Contract Extensions (`packages/mcp-core`)

All symbols in this section are pure TypeScript types and interfaces in `packages/mcp-core/src/contracts/storage.ts`, re-exported via `export type` from `packages/mcp-core/src/index.ts` (zero `node:*`, zero `process.env`, zero `Buffer`).

### 2.1 New Storage Entity & DTO Types (`packages/mcp-core/src/contracts/storage.ts`)

```ts
/** Hashed OAuth 2.1 rotating refresh token record belonging to a rotation family. */
export interface OAuthRefreshTokenRecord {
  readonly tokenHash: string;
  readonly familyId: string;
  readonly userId: string;
  readonly clientId: string;
  readonly pluginSlug: string;
  readonly scope: string;
  readonly expiresAt: IsoUtcTimestamp;
  readonly usedAt?: IsoUtcTimestamp;
  readonly replacedByHash?: string;
  readonly revokedAt?: IsoUtcTimestamp;
  readonly createdAt: IsoUtcTimestamp;
}

/** Input payload for atomically issuing a paired OAuth 2.1 access + refresh token grant. */
export interface IssueTokenGrantInput {
  readonly accessTokenHash: string;
  readonly accessTokenExpiresAt: IsoUtcTimestamp;
  readonly refreshTokenHash: string;
  readonly refreshTokenExpiresAt: IsoUtcTimestamp;
  readonly familyId: string;
  readonly userId: string;
  readonly clientId: string;
  readonly pluginSlug: string;
  readonly scope: string;
  readonly createdAt: IsoUtcTimestamp;
}

/** Paired access + refresh token records returned by {@link IStorageDriver.issueTokenGrant}. */
export interface IssuedTokenGrant {
  readonly accessToken: OAuthTokenRecord;
  readonly refreshToken: OAuthRefreshTokenRecord;
}

/** Input payload for atomically validating and rotating a single-use refresh token. */
export interface RotateRefreshTokenInput {
  readonly tokenHash: string;
  readonly clientId: string;
  readonly nowIso: IsoUtcTimestamp;
  readonly expectedPluginSlug?: string;
  readonly requestedScope?: string;
  readonly nextAccessTokenHash: string;
  readonly nextAccessTokenExpiresAt: IsoUtcTimestamp;
  readonly nextRefreshTokenHash: string;
  readonly nextRefreshTokenExpiresAt: IsoUtcTimestamp;
}

/** Discriminated result returned by {@link IStorageDriver.rotateRefreshToken}. */
export type RotateRefreshTokenResult =
  | {
      readonly status: 'rotated';
      readonly accessToken: OAuthTokenRecord;
      readonly refreshToken: OAuthRefreshTokenRecord;
      readonly previousTokenHash: string;
      readonly familyId: string;
    }
  | {
      readonly status: 'reused';
      readonly userId: string;
      readonly clientId: string;
      readonly pluginSlug: string;
      readonly familyId: string;
    }
  | { readonly status: 'invalid' }
  | { readonly status: 'invalid_scope' }
  | { readonly status: 'invalid_target' };
```

**Record & DTO Invariants (`2.1`):**
- **Hashed Secret Tokens Only:** `OAuthRefreshTokenRecord.tokenHash`, `replacedByHash`, `IssueTokenGrantInput.*Hash`, and `RotateRefreshTokenInput.*Hash` store SHA-256 hex digests — never plaintext tokens.
- **Zero-Secret Reuse Payload:** The `'reused'` variant of `RotateRefreshTokenResult` carries only `{ status: 'reused', userId, clientId, pluginSlug, familyId }`; it MUST NOT carry plaintext tokens, token hashes, or user email addresses.
- **Clean Optional Keys:** When `usedAt`, `replacedByHash`, or `revokedAt` is `NULL` in persistence, mapped `OAuthRefreshTokenRecord` objects MUST omit those keys rather than setting them to `undefined`, matching `OAuthTokenRecord` (`revokedAt`).

### 2.2 `IStorageDriver` Interface Additions & Updates

`IStorageDriver` adds two methods and updates `revokeClientTokens` while keeping `issueAccessToken` unchanged:

```ts
export interface IStorageDriver {
  // ... existing 20 methods (including issueAccessToken preserved untouched) ...

  issueTokenGrant(input: IssueTokenGrantInput): Promise<IssuedTokenGrant>;
  rotateRefreshToken(input: RotateRefreshTokenInput): Promise<RotateRefreshTokenResult>;
  revokeClientTokens(
    userId: string,
    clientId: string,
    revokedAtIso: IsoUtcTimestamp,
  ): Promise<number>;
}
```

### 2.3 Exact Method Semantics (`issueTokenGrant`, `rotateRefreshToken`, `revokeClientTokens`)

| Method | Pre-Checks & Atomic Transaction Semantics |
| :--- | :--- |
| `issueTokenGrant(input)` | 1. Validates `assertValidPluginSlug(input.pluginSlug)` before mutating state.<br>2. Inside a single atomic transaction (`BEGIN IMMEDIATE`):<br>   a. Sets `revoked_at = input.createdAt` on all active (`revoked_at IS NULL`) `oauth_tokens` rows for `(input.userId, input.clientId)`.<br>   b. Sets `revoked_at = input.createdAt` on all active unused (`revoked_at IS NULL AND used_at IS NULL`) `oauth_refresh_tokens` rows for `(input.userId, input.clientId)`.<br>   c. Inserts the new `oauth_tokens` row (`revoked_at = NULL`).<br>   d. Inserts the new `oauth_refresh_tokens` row (`used_at = NULL`, `replaced_by_hash = NULL`, `revoked_at = NULL`).<br>3. Rolls back completely on constraint failure (duplicate `accessTokenHash` / `refreshTokenHash` PK or missing `userId` FK), leaving prior active access and refresh tokens intact.<br>4. Returns `{ accessToken, refreshToken }` with `revokedAt`, `usedAt`, and `replacedByHash` omitted. |
| `rotateRefreshToken(input)` | Executes inside a single atomic transaction (`BEGIN IMMEDIATE`) evaluating conditions in strict precedence order:<br>1. **Not Found / Client Mismatch / Expired / Unused-Revoked -> `'invalid'` (zero mutation):**<br>   If no row exists for `input.tokenHash`, OR `row.client_id !== input.clientId`, OR `row.expires_at <= input.nowIso`, OR (`row.revoked_at !== null && row.used_at === null`): commit read transaction and return `{ status: 'invalid' }`.<br>   *(Security note: checking `row.client_id !== input.clientId` and `row.expires_at <= input.nowIso` before `row.used_at !== null` prevents a mismatched client from DoS-revoking another client's family and prevents an already-expired historical token from revoking a newer re-authorized `(user_id, client_id)` session.)*<br>2. **Reuse Detected -> `'reused'` (atomic family + client access revocation):**<br>   If `row.used_at !== null` (whether `row.revoked_at` is `null` or non-`null`):<br>   a. Set `revoked_at = input.nowIso` on all `oauth_refresh_tokens` rows matching `family_id = row.family_id AND revoked_at IS NULL AND used_at IS NULL`.<br>   b. Set `revoked_at = input.nowIso` on all `oauth_tokens` rows matching `user_id = row.user_id AND client_id = row.client_id AND revoked_at IS NULL`.<br>   c. Commit and return `{ status: 'reused', userId: row.user_id, clientId: row.client_id, pluginSlug: row.plugin_slug, familyId: row.family_id }`.<br>3. **Target Resource Check -> `'invalid_target'` (zero mutation):**<br>   If `input.expectedPluginSlug !== undefined && row.plugin_slug !== input.expectedPluginSlug`: commit and return `{ status: 'invalid_target' }` without consuming `row` or revoking any tokens.<br>4. **Scope Check (OAuth 2.1 §6) -> `'invalid_scope'` (zero mutation):**<br>   Determine `effectiveScope`:<br>   - If `input.requestedScope === undefined`: `effectiveScope = row.scope` (preserves originally granted scope, including `''` when originally authorized without `scope`).<br>   - Else (`input.requestedScope` provided): validate `input.requestedScope.length > 0` and split on `' '`; if any segment is `''` (double/leading/trailing spaces), OR if any token is absent from `grantedSet` (`row.scope === '' ? new Set() : new Set(row.scope.split(' '))`), commit and return `{ status: 'invalid_scope' }` without consuming `row` or revoking any tokens. Note: when `row.scope === ''`, any non-undefined `requestedScope` is an escalation and returns `'invalid_scope'`; when `row.scope` is non-empty and `requestedScope === ''`, explicit empty `scope` violates RFC 6749 §3.3 (`invalid_scope`, consistent with `GET /oauth/authorize` and `dcr.ts`). Otherwise `effectiveScope = input.requestedScope` (downscoping persists into both rotated tokens so subsequent rotations cannot re-escalate dropped scopes).<br>5. **Valid Active Rotation -> `'rotated'`:**<br>   a. Update `oauth_refresh_tokens` setting `used_at = input.nowIso`, `replaced_by_hash = input.nextRefreshTokenHash` `WHERE token_hash = input.tokenHash AND used_at IS NULL AND revoked_at IS NULL`.<br>   b. Insert rotated `oauth_refresh_tokens` row with `token_hash = input.nextRefreshTokenHash`, `family_id = row.family_id`, `user_id = row.user_id`, `client_id = row.client_id`, `plugin_slug = row.plugin_slug`, `scope = effectiveScope`, `expires_at = input.nextRefreshTokenExpiresAt`, `used_at = NULL`, `replaced_by_hash = NULL`, `revoked_at = NULL`, `created_at = input.nowIso`.<br>   c. Revoke prior active `oauth_tokens` for `(row.user_id, row.client_id)` setting `revoked_at = input.nowIso` `WHERE user_id = ? AND client_id = ? AND revoked_at IS NULL`.<br>   d. Insert new `oauth_tokens` row with `token_hash = input.nextAccessTokenHash`, `user_id = row.user_id`, `client_id = row.client_id`, `plugin_slug = row.plugin_slug`, `scope = effectiveScope`, `expires_at = input.nextAccessTokenExpiresAt`, `revoked_at = NULL`, `created_at = input.nowIso`.<br>   e. Commit and return `{ status: 'rotated', accessToken, refreshToken, previousTokenHash: input.tokenHash, familyId: row.family_id }`.<br>   f. On any SQLite error (e.g., PK collision on `nextAccessTokenHash` or `nextRefreshTokenHash`), `ROLLBACK` and rethrow so the presented refresh token remains unused and prior active access token remains active. |
| `revokeClientTokens(userId, clientId, revokedAtIso)` | Inside `BEGIN IMMEDIATE` ... `COMMIT` (`ROLLBACK` on error):<br>1. `UPDATE oauth_tokens SET revoked_at = ? WHERE user_id = ? AND client_id = ? AND revoked_at IS NULL`<br>2. `UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE user_id = ? AND client_id = ? AND revoked_at IS NULL AND used_at IS NULL`<br>Returns `Number(accessResult.changes)` (count of newly revoked `oauth_tokens` rows) for full `TSK-02.8` backwards compatibility. |
| `issueAccessToken(input)` | Preserved untouched (`packages/storage-sqlite/src/sqlite-storage-driver.ts`). |

### 2.4 Barrel Re-Exports (`packages/mcp-core/src/index.ts`)

Add the five new type exports alongside existing storage type exports in `packages/mcp-core/src/index.ts`:
- `IssueTokenGrantInput`
- `IssuedTokenGrant`
- `OAuthRefreshTokenRecord`
- `RotateRefreshTokenInput`
- `RotateRefreshTokenResult`

---

## 3. SQLite Schema Migration (`packages/storage-sqlite/src/sqlite-storage-driver.ts`)

### 3.1 Idempotent `SCHEMA_SQL` DDL Addition

Append the following table and partial indexes to `SCHEMA_SQL` executed by `SqliteStorageDriver.migrate()`:

```sql
CREATE TABLE IF NOT EXISTS oauth_refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  family_id TEXT NOT NULL,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_id TEXT NOT NULL,
  plugin_slug TEXT NOT NULL,
  scope TEXT NOT NULL,
  expires_at TEXT NOT NULL,
  used_at TEXT,
  replaced_by_hash TEXT,
  revoked_at TEXT,
  created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_refresh_tokens_family_active
  ON oauth_refresh_tokens (family_id)
  WHERE revoked_at IS NULL AND used_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_oauth_refresh_tokens_user_client_active
  ON oauth_refresh_tokens (user_id, client_id)
  WHERE revoked_at IS NULL AND used_at IS NULL;
```

### 3.2 Migration & Cascade Guarantees

- **Idempotency on Existing Databases:** `CREATE TABLE IF NOT EXISTS` and `CREATE INDEX IF NOT EXISTS` allow existing SQLite databases created prior to `TSK-02.9` to migrate cleanly without data loss.
- **`TSK-06.1` Inactivity Purge Compatibility:** `user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE` combined with `enableForeignKeyConstraints: true` and `PRAGMA foreign_keys = ON` guarantees that `SqliteStorageDriver.purgeInactiveUsers(cutoffIso)` (invoked by `apps/mcp-gateway/src/purge.ts` and `purge-worker.ts`) permanently cascades deletions to `oauth_refresh_tokens` without modifying `purge.ts`.
- **SQL Hygiene & D1 Portability:** All SQL statements remain 100% parameterized (`?` placeholders, zero string interpolation) and use standard SQLite DDL/DML compatible with Cloudflare D1 (`TSK-01.5`).

---

## 4. Gateway OAuth 2.1 Protocol Changes (`apps/mcp-gateway`)

All gateway source modules under `apps/mcp-gateway/src/oauth/*` and `apps/mcp-gateway/src/index.ts` MUST remain 100% pure Web Standards (zero `node:*`, zero `process.env`, zero `Buffer`, zero `/* v8 ignore */`).

### 4.1 RFC 8414 Discovery Metadata (`apps/mcp-gateway/src/oauth/discovery.ts`)

Update `AuthorizationServerMetadata` and `buildAuthorizationServerMetadata`:

```ts
export interface AuthorizationServerMetadata {
  readonly issuer: string;
  readonly authorization_endpoint: string;
  readonly token_endpoint: string;
  readonly registration_endpoint: string;
  readonly response_types_supported: readonly ['code'];
  readonly grant_types_supported: readonly ['authorization_code', 'refresh_token'];
  readonly code_challenge_methods_supported: readonly ['S256'];
  readonly token_endpoint_auth_methods_supported: readonly ['none'];
  readonly client_id_metadata_document_supported: true;
  readonly scopes_supported?: readonly string[];
}
```

`buildAuthorizationServerMetadata` emits `grant_types_supported: ['authorization_code', 'refresh_token']`.

### 4.2 Dynamic Client Registration (`apps/mcp-gateway/src/oauth/dcr.ts`)

Update `ValidatedDcrRegistration` and `validateGrantTypes`:

```ts
export interface ValidatedDcrRegistration {
  readonly redirectUris: readonly string[];
  readonly clientName?: string;
  readonly grantTypes: readonly ['authorization_code'] | readonly ['authorization_code', 'refresh_token'];
  readonly responseTypes: readonly ['code'];
  readonly tokenEndpointAuthMethod: 'none';
  readonly scope?: string;
}
```

**DCR Rules (`4.2`):**
1. When `record.grant_types` is omitted (`undefined`), default remains `['authorization_code'] as const` per RFC 7591 §2.
2. When `record.grant_types` is present, `validateGrantTypes` continues to enforce non-empty string array, allowed values `{'authorization_code', 'refresh_token'}`, and mandatory inclusion of `'authorization_code'` (rejecting `['refresh_token']` alone with `400 invalid_client_metadata`).
3. If `'refresh_token'` is present alongside `'authorization_code'`, `validateGrantTypes` returns `['authorization_code', 'refresh_token']` (deduplicated canonical order even if input contains duplicates or `'refresh_token'` before `'authorization_code'`). Otherwise returns `['authorization_code']`.
4. **Pre-Existing Clients Compatibility:** Because `OAuthClientRecord` and `oauth_clients` stay unchanged and do not persist or gate `grant_types`, already-registered DCR clients (`dcr_*`), CIMD clients (which `cimd.ts` already allows to include or omit `'refresh_token'`), and Static clients (`chatgpt`) all receive and can rotate refresh tokens at `POST /oauth/token` without re-registering.

### 4.3 Handshake Constants, Options & `POST /oauth/token` (`apps/mcp-gateway/src/oauth/handshake.ts`)

#### 4.3.1 New Constants & Types

```ts
export const DEFAULT_REFRESH_TOKEN_TTL_SECONDS = 30 * 86_400; // 2_592_000 (30 days)
export const MIN_REFRESH_TOKEN_TTL_SECONDS = 3600; // 1 hour
export const MAX_REFRESH_TOKEN_TTL_SECONDS = 60 * 86_400; // 5_184_000 (60 days)
export const MAX_REFRESH_TOKEN_LENGTH = 512;

export type OAuthTokenErrorCode =
  | 'invalid_request'
  | 'invalid_client'
  | 'invalid_grant'
  | 'invalid_scope'
  | 'unsupported_grant_type'
  | 'invalid_target'
  | 'server_error'
  | 'server_misconfigured';

export interface OAuthHandshakeRoutesOptions {
  readonly appBaseUrl?: string | undefined;
  readonly storage?: IStorageDriver | undefined;
  readonly cimdValidator: ICimdValidator;
  readonly scopesSupported?: readonly string[] | undefined;
  readonly defaultPluginSlug?: string | undefined;
  readonly authorizeHandler?: OAuthAuthorizeHandler | undefined;
  readonly now?: (() => number) | undefined;
  readonly accessTokenTtlSeconds?: number | undefined;
  readonly generateAccessToken?: (() => string) | undefined;
  readonly refreshTokenTtlSeconds?: number | undefined;
  readonly generateRefreshToken?: (() => string) | undefined;
  readonly generateFamilyId?: (() => string) | undefined;
}
```

**Route Registration Validation:**
`registerOAuthHandshakeRoutes` resolves `refreshTokenTtlSeconds = options.refreshTokenTtlSeconds ?? DEFAULT_REFRESH_TOKEN_TTL_SECONDS`. If `!Number.isSafeInteger(refreshTokenTtlSeconds) || refreshTokenTtlSeconds < MIN_REFRESH_TOKEN_TTL_SECONDS || refreshTokenTtlSeconds > MAX_REFRESH_TOKEN_TTL_SECONDS`, it throws `RangeError` synchronously at route registration. Defaults:
- `generateRefreshToken`: `() => generateOpaqueToken(DEFAULT_OPAQUE_TOKEN_BYTES)` (256-bit, 43-char unpadded Base64url).
- `generateFamilyId`: `() => crypto.randomUUID()`.

#### 4.3.2 Shared Scope Syntax & Support Guard

Extract a shared helper `isValidScopeSyntax(rawScope: string, scopesSupportedSet?: ReadonlySet<string>): boolean` used identically by `GET /oauth/authorize` and `POST /oauth/token` (`grant_type=refresh_token`):
- Returns `false` if `rawScope.length === 0 || rawScope.length > AUTHORIZE_MAX_SCOPE_LENGTH` (`1024`).
- Splits on `' '` and verifies every token matches `RFC6749_SCOPE_TOKEN_RE` (`/^[\x21\x23-\x5B\x5D-\x7E]+$/`) and, when `scopesSupportedSet` is defined and non-empty, `scopesSupportedSet.has(token)`.

#### 4.3.3 `POST /oauth/token` Dispatch & Flows

Common preamble (Steps 1–4, all responses emit `Cache-Control: no-store` and `Pragma: no-cache`):
1. Infrastructure guard (`appBaseUrl` / `storage` missing -> `503 server_misconfigured`).
2. `readBoundedTokenForm(c.req.raw)` (`application/x-www-form-urlencoded`, `8 KB` cap, fatal UTF-8, duplicate key guard).
3. `resolveTokenClientId(c.req.raw, params)` (form `client_id` OR HTTP Basic with empty secret; rejects non-empty `client_secret` with `400 invalid_client`, rejects dual auth / malformed Basic with `400 invalid_request`).
4. `grant_type` check:
   - Missing (`null`) -> `400 invalid_request` (`'grant_type is required'`).
   - `'authorization_code'` -> Authorization Code Exchange flow.
   - `'refresh_token'` -> Refresh Token Rotation flow.
   - Any other value -> `400 unsupported_grant_type` (`'Only grant_type=authorization_code and grant_type=refresh_token are supported'`).

**A. `grant_type=authorization_code` Updates:**
1. Retains existing `code`, `redirect_uri`, `code_verifier` syntactic guards, atomic `storage.consumeAuthCode(codeHash, nowIso)` BEFORE binding checks, PKCE `S256` verification, and RFC 8707 `resource` verification (`docs/architecture/oauth21-pkce-handshake.md §6.2`).
2. Mints:
   - `rawAccessToken = generateAccessToken()` -> `accessTokenHash = await hashOpaqueToken(rawAccessToken)` -> `accessTokenExpiresAt = new Date(nowMs + accessTokenTtlSeconds * 1000).toISOString()` (`3600`s default).
   - `rawRefreshToken = generateRefreshToken()` -> `refreshTokenHash = await hashOpaqueToken(rawRefreshToken)` -> `refreshTokenExpiresAt = new Date(nowMs + refreshTokenTtlSeconds * 1000).toISOString()` (`2_592_000`s default).
   - `familyId = generateFamilyId()`.
3. Calls `await storage.issueTokenGrant({ accessTokenHash, accessTokenExpiresAt, refreshTokenHash, refreshTokenExpiresAt, familyId, userId: consumed.userId, clientId: consumed.clientId, pluginSlug: consumed.pluginSlug, scope: consumed.scope, createdAt: nowIso })` (atomically revoking prior active access and unused refresh tokens for `(consumed.userId, consumed.clientId)` across all Triad kinds: `static`, `cimd`, `dcr`).
4. Calls `await storage.touchUserActivity(consumed.userId, nowIso)`.
5. Returns `200 OK` JSON (`Cache-Control: no-store`, `Pragma: no-cache`):
   ```json
   {
     "access_token": "<rawAccessToken>",
     "token_type": "Bearer",
     "expires_in": 3600,
     "refresh_token": "<rawRefreshToken>"
   }
   ```
   including `"scope": consumed.scope` iff `consumed.scope.length > 0`.

**B. `grant_type=refresh_token` Flow:**
1. **Syntactic `refresh_token` Check:**
   Require `rawRefreshToken !== null && rawRefreshToken.length > 0 && rawRefreshToken.length <= MAX_REFRESH_TOKEN_LENGTH && !/\s/.test(rawRefreshToken) && !CONTROL_CHAR_RE.test(rawRefreshToken)`. Otherwise return `400 invalid_request` (`'Valid refresh_token is required'`).
2. **Pre-DB `scope` Validation:**
   Extract `rawScope = params.get('scope')`. If `rawScope !== null` and `!isValidScopeSyntax(rawScope, scopesSupportedSet)`, return `400 invalid_scope` (`'Invalid or unsupported scope'`) BEFORE touching storage.
3. **Pre-DB `resource` Validation:**
   Extract `resourceParam = params.get('resource')`. If `resourceParam !== null`:
   - Evaluate `const resourceResult = tryResolveResourcePluginSlug(resourceParam, normalizedBaseUrl, defaultPluginSlug)`.
   - If `!resourceResult.ok`: return `400 invalid_target` (`'Invalid resource indicator'` / `resourceResult.message`) BEFORE touching storage.
   - Set `expectedPluginSlug = resourceResult.target.pluginSlug`.
4. **Atomic Hash Lookup & Rotation (`try ... catch`):**
   - Compute `nowMs = now()`, `nowIso = new Date(nowMs).toISOString()`, `tokenHash = await hashOpaqueToken(rawRefreshToken)`.
   - Mint candidate replacement tokens and digests in memory:
     - `nextAccessToken = generateAccessToken()` -> `nextAccessTokenHash = await hashOpaqueToken(nextAccessToken)` -> `nextAccessTokenExpiresAt = new Date(nowMs + accessTokenTtlSeconds * 1000).toISOString()`.
     - `nextRefreshToken = generateRefreshToken()` -> `nextRefreshTokenHash = await hashOpaqueToken(nextRefreshToken)` -> `nextRefreshTokenExpiresAt = new Date(nowMs + refreshTokenTtlSeconds * 1000).toISOString()`.
   - Call `const rotation = await storage.rotateRefreshToken({ tokenHash, clientId: clientResolution.clientId, nowIso, ...(expectedPluginSlug !== undefined ? { expectedPluginSlug } : {}), ...(rawScope !== null ? { requestedScope: rawScope } : {}), nextAccessTokenHash, nextAccessTokenExpiresAt, nextRefreshTokenHash, nextRefreshTokenExpiresAt })`.
   - Switch on `rotation.status`:
     - `'invalid'`: return `400 invalid_grant` (`'Refresh token is invalid, expired, or revoked'`).
     - `'reused'`: emit sanitized structured `console.warn` (zero tokens, zero hashes, zero `familyId`, zero `userId`, zero PII/email):
       ```ts
       console.warn(
         JSON.stringify({
           ts: nowIso,
           level: 'warn',
           event: 'oauth_refresh_token_reuse_detected',
           client_id: rotation.clientId,
           plugin_slug: rotation.pluginSlug,
         }),
       );
       ```
       and return the **identical** generic `400 invalid_grant` (`'Refresh token is invalid, expired, or revoked'`) so callers cannot oracle reuse vs expiry/unknown token.
     - `'invalid_target'`: return `400 invalid_target` (`'Requested resource does not match authorized target'`).
     - `'invalid_scope'`: return `400 invalid_scope` (`'Requested scope exceeds originally granted scope'`).
     - `'rotated'`:
       - Call `await storage.touchUserActivity(rotation.accessToken.userId, nowIso)`.
       - Return `200 OK` JSON (`Cache-Control: no-store`, `Pragma: no-cache`):
         ```json
         {
           "access_token": "<nextAccessToken>",
           "token_type": "Bearer",
           "expires_in": 3600,
           "refresh_token": "<nextRefreshToken>"
         }
         ```
         including `"scope": rotation.accessToken.scope` iff `rotation.accessToken.scope.length > 0`.
   - On unexpected exception: return `500 server_error` (`'Token exchange failed'`).

### 4.4 Gateway Barrel Exports (`apps/mcp-gateway/src/index.ts`)

Add the 4 new value constants exported by `./oauth/handshake.js` to the barrel re-export block in `apps/mcp-gateway/src/index.ts`:
- `DEFAULT_REFRESH_TOKEN_TTL_SECONDS`
- `MAX_REFRESH_TOKEN_LENGTH`
- `MAX_REFRESH_TOKEN_TTL_SECONDS`
- `MIN_REFRESH_TOKEN_TTL_SECONDS`

`GatewayAppOptions.handshakeOptions` (`Omit<OAuthHandshakeRoutesOptions, ...>`) automatically propagates `refreshTokenTtlSeconds`, `generateRefreshToken`, and `generateFamilyId` into `registerOAuthHandshakeRoutes` inside `createApp` with no structural changes to `createApp`.

---

## 5. Zero-Leakage Error Matrix, Security Invariants & Traceability

### 5.1 `POST /oauth/token` Zero-Leakage Error Matrix

All `POST /oauth/token` responses MUST include `Cache-Control: no-store` and `Pragma: no-cache`, and MUST NEVER echo `code`, `code_verifier`, `access_token`, `refresh_token`, `client_secret`, `codeHash`, `tokenHash`, `familyId`, `userId`, `email`, or SQL diagnostics.

| Grant / Stage | Condition | HTTP | `error` | `error_description` | Storage Side Effect |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Common | Missing `appBaseUrl` or `storage` | `503` | `server_misconfigured` | Fixed message | None |
| Common | Non-form Content-Type, empty/errored body, bad UTF-8, duplicate param, dual auth, malformed Basic, bad/missing `client_id`, missing `grant_type` | `400` | `invalid_request` | Fixed message | None |
| Common | Payload `Content-Length` or streamed body `> 8192` bytes | `413` | `invalid_request` | `'Token payload exceeds maximum allowed size'` | None |
| Common | `client_secret` in form body or non-empty Basic secret | `400` | `invalid_client` | `'Public PKCE clients must not supply client_secret'` | None |
| Common | `grant_type` not in `{'authorization_code', 'refresh_token'}` | `400` | `unsupported_grant_type` | `'Only grant_type=authorization_code and grant_type=refresh_token are supported'` | None |
| `authorization_code` | Invalid/missing `code`, `redirect_uri`, or `code_verifier` | `400` | `invalid_request` | Fixed message | None |
| `authorization_code` | Missing/expired/used `code`, wrong `client_id`/`redirect_uri`/PKCE `S256` | `400` | `invalid_grant` | Fixed message | `code` burned atomically |
| `authorization_code` | Invalid or mismatched `resource` | `400` | `invalid_target` | `'Requested resource does not match authorized target'` | `code` burned atomically |
| `refresh_token` | Missing, empty, `> 512` chars, whitespace, or control chars in `refresh_token` | `400` | `invalid_request` | `'Valid refresh_token is required'` | None |
| `refresh_token` | Pre-DB `scope` empty, `> 1024`, invalid RFC 6749 token, or outside `scopesSupported` | `400` | `invalid_scope` | `'Invalid or unsupported scope'` | None (token preserved) |
| `refresh_token` | Pre-DB invalid/cross-origin/bad-slug `resource` | `400` | `invalid_target` | `'Invalid resource indicator'` / `'Resource must target /<plugin_slug>/mcp'` | None (token preserved) |
| `refresh_token` | Unknown hash, `client_id` mismatch, expired (`expires_at <= nowIso`), or unused-revoked (`revoked_at IS NOT NULL AND used_at IS NULL`) | `400` | `invalid_grant` | `'Refresh token is invalid, expired, or revoked'` | None |
| `refresh_token` | Reuse detected (`used_at IS NOT NULL`) | `400` | `invalid_grant` | `'Refresh token is invalid, expired, or revoked'` | Revokes `family_id` unused refresh tokens + `(user_id, client_id)` active access tokens; emits zero-secret `console.warn` |
| `refresh_token` | Valid `resource` slug mismatches `row.plugin_slug` | `400` | `invalid_target` | `'Requested resource does not match authorized target'` | None (token preserved) |
| `refresh_token` | Requested `scope` exceeds `row.scope` (incl. non-empty scope when granted scope is `''`) | `400` | `invalid_scope` | `'Requested scope exceeds originally granted scope'` | None (token preserved) |
| Either | Unexpected crypto or storage driver exception | `500` | `server_error` | `'Token exchange failed'` | Rolled back cleanly |

### 5.2 Traceability Matrix (`docs/rules/core-invariants.md`)

| `core-invariants.md` Section | Spec Mapping (`oauth21-refresh-tokens.md`) |
| :--- | :--- |
| **§1 Protocol & Transport Fidelity** | §4.1 (RFC 8414 `grant_types_supported` update without ad-hoc endpoints). |
| **§2 OAuth 2.1, Universal Client Triad & Anti-SSRF** | §2–§4 (SHA-256 `token_hash` only in SQLite; atomic single-use rotation; reuse-triggered family & `(user_id, client_id)` revocation; Triad `static`/`cimd`/`dcr` parity including existing `dcr_*` clients; keeping 1h `access_token` TTL). |
| **§3 Multi-Tenant Vault, Cryptography & Zero-Trust Privacy** | §2.3 & §3 (`(user_id, client_id, plugin_slug)` binding; `ON DELETE CASCADE` on `users(id)` preserving `TSK-06.1` 60-day purge; `touchUserActivity` on refresh rotation). |
| **§4 Secrets, Logging & Memory Hygiene** | §2.1, §4.3.3, §5.1 (zero plaintext tokens in DB; zero-secret `console.warn` on reuse omitting tokens, hashes, `familyId`, `userId`, and emails; zero-oracle `400 invalid_grant`). |
| **§6 Isomorphic Portability & Plugin Decoupling** | §2 & §4 (`IStorageDriver` async boundary preserving D1 portability; pure Web Standards `crypto.randomUUID` / `crypto.subtle` across `packages/mcp-core` and `apps/mcp-gateway/src/oauth/*` + `index.ts`). |

---

## 6. Existing Test Update Map & Verification Criteria

### 6.1 Existing Tests & Mock `IStorageDriver` Impact Map

Inspected across `packages/*/test/*.ts` and `apps/*/test/*.ts`:

| File & Lines | Current Assertion / Mock | Required Update for `TSK-02.9` |
| :--- | :--- | :--- |
| `packages/mcp-core/test/contracts.test.ts` (`#L530-L635`) | Asserts `keyof IStorageDriver` equals 20 methods and checks each method's exact signature. | Add type assertions for `OAuthRefreshTokenRecord`, `IssueTokenGrantInput`, `IssuedTokenGrant`, `RotateRefreshTokenInput`, `RotateRefreshTokenResult`; update `keyof IStorageDriver` union to 22 methods (`issueTokenGrant`, `rotateRefreshToken`) and assert their signatures. |
| `packages/storage-sqlite/test/sqlite-storage-driver.test.ts` (`#L44-L48`, `#L170-L289`, `#L652-L662`) | Asserts `SqliteStorageDriver` matches `IStorageDriver`, tests cascade delete across 4 tables, and tests `revokeClientTokens`. | Verify `oauth_refresh_tokens` cascade deletion in the purge cascade test, verify `revokeClientTokens` revokes unused refresh tokens alongside access tokens, and add dedicated unit tests for `issueTokenGrant` (incl. rollback and slug guard) and `rotateRefreshToken` (all 5 `status` variants, scope narrowing/escalation, reuse family + access revocation, rollback). |
| `apps/mcp-gateway/test/discovery.test.ts` (`#L38`, `#L122`) | Asserts `grant_types_supported: ['authorization_code']`. | Update expected value to `['authorization_code', 'refresh_token']`. |
| `apps/mcp-gateway/test/dcr.test.ts` (`#L84`, `#L344`) | Passes `grant_types: ['authorization_code', 'refresh_token']` and expects normalized `['authorization_code']`. | Update both expectations to `['authorization_code', 'refresh_token']`, add order-normalization/deduplication test (`['refresh_token', 'authorization_code', 'refresh_token']`), and keep omitted-default (`['authorization_code']`) and `['refresh_token']`-only rejection assertions intact. |
| `apps/mcp-gateway/test/handshake.test.ts` (`#L140-L163`, `#L767-L872`, `#L1185-L1199`) | Asserts `grant_type: 'refresh_token'` returns `400 unsupported_grant_type` (`#L1190-L1199`); asserts `authorization_code` token JSON without `refresh_token`. | Switch unsupported-grant test to `'client_credentials'`; verify `refresh_token` issuance & hash-only `oauth_refresh_tokens` persistence across Triad (`static`, `cimd`, `dcr`); verify new exported constants & `refreshTokenTtlSeconds` `RangeError` bounds; add comprehensive `grant_type=refresh_token` test suite (all error matrix rows, rotation chain, reuse detection + `console.warn` check, scope narrowing/escalation, `resource` check, HTTP Basic empty secret). |
| `apps/mcp-gateway/test/token-rotation.test.ts` (`#L263-L335`) | Spies on `storage.issueAccessToken` (`#L280`) during `POST /oauth/token` (`grant_type=authorization_code`) to simulate atomic rollback. | Update spy to `storage.issueTokenGrant` (since `POST /oauth/token` calls `issueTokenGrant`), and extend tests to verify prior active refresh tokens are revoked on re-authorization (`issueTokenGrant`) and `revokeClientTokens`, and preserved on rollback. |
| Partial `IStorageDriver` mocks (`cimd.test.ts`, `client-resolver.test.ts`, `dcr.test.ts`, `handshake.test.ts` `#L373`/`#L598`/`#L1393`, `purge.test.ts`) & integration suites (`consent-flow.test.ts`, `auth-context.test.ts`, `multi-client-homologation-e2e.test.ts`) | Mock only specific methods via `as unknown as IStorageDriver` or call `issueAccessToken`/`revokeClientTokens`/`discovery`/`dcr` directly. | Already compatible with zero breaking changes (`multi-client-homologation-e2e.test.ts` MAY additionally assert silent `refresh_token` rotation across Triad clients). |

### 6.2 Verification Criteria (QA Step 2 & Coder Step 3)

1. **Pre-Implementation Red Tests (`Step 2`):**
   - Failing tests in `packages/mcp-core/test/contracts.test.ts`, `packages/storage-sqlite/test/sqlite-storage-driver.test.ts`, and `apps/mcp-gateway/test/{discovery,dcr,handshake,token-rotation}.test.ts` fail reproducibly against the pre-change codebase before any source edits in `packages/` or `apps/`.
2. **Post-Implementation Gates (`Step 3`):**
   - `npm run build` exits `0` with clean ESM `.js`/`.d.ts` output across all workspaces.
   - `npm run gate` exits `0` (`eslint .`, `prettier --check .`, `tsc --noEmit` across workspaces, `vitest run --coverage`).
   - **100% V8 statement coverage** on `packages/mcp-core/src/**`, `packages/storage-sqlite/src/**`, and `apps/mcp-gateway/src/**` with **zero** `/* v8 ignore */`.
   - Static portability tests confirm zero `node:*`, zero `process.env`, and zero `Buffer` across `packages/mcp-core/src/**` and `apps/mcp-gateway/src/{oauth/{discovery,dcr,handshake}.ts,index.ts}`.
   - `npm audit --audit-level=high` exits `0`.
