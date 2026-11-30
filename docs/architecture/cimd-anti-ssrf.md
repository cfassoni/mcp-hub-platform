# Architecture & Security Specification: CIMD Validator & Anti-SSRF Guardrails (`TSK-02.3` / #21)

- **Task:** `TSK-02.3` (GitHub Issue `#21`)
- **Tier:** Complex (`AGENTS.md §0`)
- **Status:** Accepted (Approved by PO on 2026-11-30)
- **Target Workspace:** `apps/mcp-gateway` (`@mcphub/gateway`)
- **Canonical Standards & References:**
  - `AGENTS.md` (Protocol Fidelity, Isomorphic Runtime Portability, Security & Error Handling)
  - `docs/rules/core-invariants.md` §§2, 4, 6
  - `docs/architecture/mcp-core-contracts.md` (`IStorageDriver`, `OAuthClientKind`, `OAuthClientRecord`, `OAuthTokenEndpointAuthMethod`, `UpsertOAuthClientInput`, `IsoUtcTimestamp`)
  - `tsconfig.base.json` (`strict`, `noUncheckedIndexedAccess`, `noImplicitOverride`, `isolatedModules`, `verbatimModuleSyntax`, `NodeNext` ESM)
  - `eslint.config.js` (`typescript-eslint` recommended — zero `any`, zero `{}` empty object types)
  - [OAuth Client ID Metadata Document (`draft-ietf-oauth-client-id-metadata-document`)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-client-id-metadata-document)
  - [OAuth 2.1 (`draft-ietf-oauth-v2-1`)](https://datatracker.ietf.org/doc/html/draft-ietf-oauth-v2-1)
  - [RFC 3986](https://datatracker.ietf.org/doc/html/rfc3986) (URI Generic Syntax)
  - [RFC 6890](https://datatracker.ietf.org/doc/html/rfc6890) (Special-Purpose IP Address Registries)
  - [RFC 8252 §7.3](https://datatracker.ietf.org/doc/html/rfc8252#section-7.3) (OAuth 2.0 for Native Apps — Loopback Interface Redirection)

---

## 1. Scope & Explicit Non-Scope

### 1.1 Scope

Defines the canonical Client ID Metadata Document (`CIMD`) validator, pure Web-Standards Anti-SSRF classifier, Node.js 26 DNS-pinning Anti-SSRF fetch adapter, 1-hour TTL cache + singleflight coordinator, and `@mcphub/gateway` integration hooks:

1. **Pure Web-Standards SSRF Classifier & URL/IP Validator (`apps/mcp-gateway/src/oauth/ssrf.ts`):** Fail-closed hostname blocklist, non-canonical IPv4 defense, full IPv4/IPv6 CIDR parser (`isPublicUnicastIp`), and URL guard (`assertPublicHttpsUrl`) with zero `node:*`, zero `process.env`, and zero `Buffer`.
2. **Pure Web-Standards CIMD Validator & Safe Fetcher (`apps/mcp-gateway/src/oauth/cimd.ts`):** Canonical `client_id` URL parser (`isCimdClientId`, `parseCimdClientIdUrl`), redirect-safe fetch loop (`<= 3` hops, `64 KB` body cap, `5 s` end-to-end deadline), strict CIMD metadata validator (`validateCimdMetadata`), bounded 1-hour TTL cache with `Cache-Control` clamping, in-flight singleflight deduplication, optional `IStorageDriver` persistence sync (`kind: 'cimd'`), and zero-leakage `CimdValidationError`.
3. **Node.js 26 DNS-Pinning Anti-SSRF Fetch Adapter (`apps/mcp-gateway/src/node-ssrf-fetch.ts`):** Host-runtime `createNodeSsrfFetch` using `node:dns/promises` + `node:https` that validates every resolved `A`/`AAAA` address before opening a socket and pins the TCP connection to the validated IP while preserving TLS SNI (`servername`) and certificate verification (`rejectUnauthorized: true`), wired into `apps/mcp-gateway/src/node-server.ts` (`createNodeGatewayServer`).
4. **Gateway Integration Hooks & Barrel Exports (`apps/mcp-gateway/src/index.ts`):** Adds `cimdValidator?: ICimdValidator` and `cimdFetch?: CimdFetchFn` to `GatewayAppOptions`, wires default pure Web-Standards `createCimdValidator` composition in `createApp`, and re-exports public CIMD/SSRF APIs from `@mcphub/gateway`.

### 1.2 Explicit Non-Scope

- Dynamic Client Registration (`TSK-02.4`, RFC 7591 `POST /oauth/register`).
- Static pre-configured ChatGPT client validation (`TSK-02.5`).
- `/oauth/authorize` and `/oauth/token` PKCE `S256` handshake (`TSK-02.6`).
- SSO session (`mcphub_session`) and 1-click consent UI (`TSK-02.7`).
- Token auto-rotation (`TSK-02.8`).
- Dynamic plugin routing (`TSK-03.1`), Streamable HTTP transport (`TSK-03.2`), and Bearer auth middleware (`TSK-03.3`).
- Third-party HTTP, IP-parsing, CIDR, or Anti-SSRF runtime dependencies (`@mcphub/gateway` adds zero new npm dependencies).
- Reading `process.env` inside `apps/mcp-gateway/src/oauth/*`, `config.ts`, or `index.ts`.

---

## 2. CIMD `client_id` URL Contract (`isCimdClientId`, `parseCimdClientIdUrl`)

Per `draft-ietf-oauth-client-id-metadata-document` and `docs/rules/core-invariants.md §2`, a CIMD `client_id` MUST be an HTTPS URL identifying a metadata document. To eliminate URL parser differentials across HTTP stacks and proxies, `parseCimdClientIdUrl(clientId: string): URL` enforces **all** of the following invariants synchronously before any network I/O:

| Rule | Exact Invariant | Failure Code |
| :--- | :--- | :--- |
| **Type & Length** | `typeof clientId === 'string'`, `1 <= clientId.length <= 2048` (`CIMD_MAX_URL_LENGTH`). | `INVALID_CLIENT_ID` |
| **No Whitespace / Control Chars / Backslash** | Rejects leading/trailing whitespace, ASCII control characters (`\u0000-\u001f`, `\u007f`), and `\` anywhere in `clientId`. | `INVALID_CLIENT_ID` |
| **Valid WHATWG URL** | `new URL(clientId)` succeeds without throwing. | `INVALID_CLIENT_ID` |
| **HTTPS Only** | `url.protocol === 'https:'`. | `INVALID_CLIENT_ID` |
| **Non-Root Path** | `url.pathname.length > 1` (rejects bare origins such as `https://claude.ai` or `https://claude.ai/`). | `INVALID_CLIENT_ID` |
| **Default Port 443 Only** | `url.port === ''` AND authority MUST NOT specify an explicit `:443` or non-443 port (see differential rule below). | `INVALID_CLIENT_ID` |
| **No Embedded Credentials** | `url.username === '' && url.password === ''` (and no empty `@` authority marker). | `INVALID_CLIENT_ID` |
| **No Fragment** | `url.hash === ''` and `!clientId.includes('#')` (rejects bare trailing `#` as well as non-empty fragments). | `INVALID_CLIENT_ID` |
| **No Dot-Segments** | Rejects `.` and `..` path segments, both raw (`/./`, `/../`, trailing `/.` or `/..`) and percent-encoded (`%2e` / `%2E` case-insensitive segment variants such as `/%2e/`, `/%2e%2e/`, `/%2e`, `/.%2e/`, `/%2e./`). | `INVALID_CLIENT_ID` |
| **Canonical String Match** | `clientId === url.href` strictly. | `INVALID_CLIENT_ID` |

### 2.1 Why `clientId === url.href` and `:443` Rejection Matter

In WHATWG URL parsing, `new URL('https://example.com:443/client.json')` drops the default HTTPS port `:443`, producing `url.port === ''` and `url.href === 'https://example.com/client.json'`. Likewise, `new URL('https://example.com/a/../client.json')` resolves `..` in `url.href`, `new URL('https://@example.com/client.json')` strips the bare `@`, `new URL('https://example.com/client.json#')` strips the trailing `#`, and `new URL('https://EXAMPLE.COM/client.json')` lowercases the host. Requiring `clientId === url.href` guarantees:

1. Explicit `:443` (e.g., `https://example.com:443/client.json`) and non-443 ports (`url.port !== ''`) are both rejected deterministically, preventing cache-key fragmentation (`https://example.com/c.json` vs `https://example.com:443/c.json`) and `client_id` equality mismatches.
2. Uppercase schemes/hosts, bare `@`, trailing `#`, and raw dot-segments cannot pass silently through parser normalization.
3. Explicit segment inspection against `%2e` / `%2E` closes percent-encoded dot-segment bypasses regardless of runtime URL parser behavior.

### 2.2 Responsibility Split: `isCimdClientId` vs. Anti-SSRF (`ssrf.ts`)

- `isCimdClientId(clientId: string): boolean` returns `true` iff `parseCimdClientIdUrl(clientId)` succeeds (pure syntactic/canonical CIMD `client_id` check). It does **not** perform DNS resolution and does **not** swallow SSRF-targeted HTTPS URLs like `https://localhost/app.json` or `https://127.0.0.1/app.json` as non-CIMD strings.
- Consequently, when an OAuth authorization handler (`TSK-02.6`) checks `isCimdClientId(clientId)`, a malicious URL such as `https://169.254.169.254/latest/meta-data` is recognized as a CIMD URL, routed to `cimdValidator.resolveClient(clientId)`, and immediately rejected fail-closed with `CimdValidationError('SSRF_BLOCKED', ...)` instead of falling through to DCR/static client lookup.

---

## 3. Anti-SSRF Policy (`apps/mcp-gateway/src/oauth/ssrf.ts`)

`apps/mcp-gateway/src/oauth/ssrf.ts` MUST be 100% pure Web Standards (zero `node:*`, zero `process.env`, zero `Buffer`) and fail closed on any unrecognized, ambiguous, non-public, or malformed host/IP input.

### 3.1 Blocked Hostnames (`isBlockedHostname`)

`isBlockedHostname(hostname: string): boolean` normalizes `const normalized = hostname.trim().toLowerCase()`. It returns `true` (blocked) when **any** of the following holds:

1. **Empty or Whitespace Hostname:** `normalized.length === 0` or `/\s/.test(normalized)`.
2. **Trailing-Dot FQDN Suffix:** `normalized.endsWith('.')` (prevents `localhost.`, `127.0.0.1.`, and `metadata.google.internal.` suffix bypasses).
3. **Literal IP Check:** If `normalized` is a bracketed IPv6 (`[...]`), raw IPv6 (contains `:`), or IPv4 / numeric-final-label host, returns `!isPublicUnicastIp(normalized)`. This also blocks non-canonical numeric/octal/hex/short IPv4 representations (e.g., `127.1`, `0177.0.0.1`, `0x7f.0.0.1`, `2130706433`) if passed directly outside `new URL(...)`.
4. **Single-Label Hostnames:** No `.` character in `normalized` (blocks `localhost`, `redis`, `postgres`, `metadata`, `kubernetes`, container service names).
5. **Reserved Local & Internal Zones (exact or subdomain):**
   - `localhost` or `*.localhost`
   - `local` or `*.local`
   - `internal` or `*.internal` (covers `metadata.google.internal`, `host.docker.internal`, `*.internal`)
   - `home.arpa` or `*.home.arpa`

### 3.2 IPv4 Address Validation & Blocked CIDRs (`isPublicUnicastIp`)

For IPv4, `isPublicUnicastIp(ip)` parses **strict canonical dotted-quad notation** only (`4` decimal octets `0..255` separated by `.`, rejecting leading zeros such as `0177` or `00` while allowing `'0'`). Octets are packed into an unsigned 32-bit integer (`>>> 0`) and tested against the following **fail-closed IPv4 CIDR blocklist**:

| CIDR | Purpose / RFC | Status |
| :--- | :--- | :--- |
| `0.0.0.0/8` | Current network / "this host" (RFC 1122) | Blocked |
| `10.0.0.0/8` | Private-Use (RFC 1918) | Blocked |
| `100.64.0.0/10` | Shared Address Space / CGNAT (RFC 6598) | Blocked |
| `127.0.0.0/8` | Loopback (RFC 1122) | Blocked |
| `169.254.0.0/16` | Link-Local & Cloud Instance Metadata `169.254.169.254` (RFC 3927) | Blocked |
| `172.16.0.0/12` | Private-Use (RFC 1918) | Blocked |
| `192.0.0.0/24` | IETF Protocol Assignments (RFC 6890) | Blocked |
| `192.0.2.0/24` | Documentation TEST-NET-1 (RFC 5737) | Blocked |
| `192.88.99.0/24` | Deprecated 6to4 Relay Anycast (RFC 7526) | Blocked |
| `192.168.0.0/16` | Private-Use (RFC 1918) | Blocked |
| `198.18.0.0/15` | Network Interconnect Device Benchmarking (RFC 2544) | Blocked |
| `198.51.100.0/24` | Documentation TEST-NET-2 (RFC 5737) | Blocked |
| `203.0.113.0/24` | Documentation TEST-NET-3 (RFC 5737) | Blocked |
| `224.0.0.0/4` | Multicast (RFC 5771) | Blocked |
| `240.0.0.0/4` | Reserved for Future Use & Broadcast `255.255.255.255` (RFC 1112) | Blocked |

### 3.3 IPv6 Address Validation & Blocked CIDRs (`isPublicUnicastIp`)

For IPv6, `isPublicUnicastIp(ip)`:

1. Strips matching surrounding brackets (`[...]`) if present (handling `URL.hostname` values such as `'[::1]'` as well as bare DNS answers such as `'::1'`). Rejects unbalanced brackets.
2. **Zone ID Rejection:** Rejects any address containing `%` (e.g., `fe80::1%eth0`, `[fe80::1%25eth0]`) as `false` (non-public).
3. **Full RFC 4291 / RFC 5952 IPv6 Parser:** Parses compressed (`::`, at most one occurrence) and uncompressed 8-hextet (`1..4` hex digits) forms, **including trailing embedded dotted-quad IPv4** (`a.b.c.d` occupying the final two 16-bit hextets, e.g., `::ffff:127.0.0.1`, `::127.0.0.1`, `64:ff9b::10.0.0.1`, `2001:db8::192.168.1.1`). Malformed addresses fail closed (`false`).
4. **Global Unicast + Explicit Blocklist Enforcement:** Requires the parsed 128-bit address to belong to IANA Global Unicast `2000::/3` (fail-closed on all unassigned/non-global space) **and** rejects all of the following blocked IPv6 CIDRs:

| CIDR | Purpose / RFC | Status |
| :--- | :--- | :--- |
| `::/128` | Unspecified (RFC 4291) | Blocked |
| `::1/128` | Loopback (RFC 4291) | Blocked |
| `::/96` | Deprecated IPv4-compatible IPv6 (e.g., `::127.0.0.1`, `::10.0.0.1`; encompasses `::/128` and `::1/128`) | Blocked (fail-closed) |
| `::ffff:0:0/96` | IPv4-mapped IPv6 (e.g., `::ffff:127.0.0.1`, `::ffff:7f00:1`) | Blocked (unconditionally fail-closed) |
| `::ffff:0:0:0/96` | IPv4-translated IPv6 (RFC 2765 / RFC 6890) | Blocked (fail-closed) |
| `64:ff9b::/96` | NAT64 Well-Known Prefix (RFC 6052) | Blocked |
| `64:ff9b:1::/48` | NAT64 Local-Use Prefix (RFC 8215) | Blocked |
| `100::/64` | Discard-Only Address Block (RFC 6666) | Blocked |
| `2001::/32` | Teredo Tunneling (RFC 4380) | Blocked |
| `2001:2::/48` | Benchmarking (RFC 5180) | Blocked |
| `2001:10::/28` | Deprecated ORCHID (RFC 4843) | Blocked |
| `2001:20::/28` | ORCHIDv2 (RFC 7343) | Blocked |
| `2001:db8::/32` | Documentation (RFC 3849) | Blocked |
| `2002::/16` | 6to4 (RFC 3056 / RFC 7526) | Blocked |
| `fc00::/7` | Unique Local Addresses — ULA (RFC 4193) | Blocked |
| `fe80::/10` | Link-Local Unicast (RFC 4291) | Blocked |
| `fec0::/10` | Deprecated Site-Local (RFC 3879) | Blocked |
| `ff00::/8` | Multicast (RFC 4291) | Blocked |

> **Design Note (`::/96` and `::ffff:0:0/96`):** Both deprecated IPv4-compatible (`::/96`) and IPv4-mapped (`::ffff:0:0/96`) prefixes are unconditionally blocked (`false`) even when the embedded 32 bits represent a public IPv4 address. Public CIMD hosts must resolve to standard IPv4 `A` records or native global IPv6 `2000::/3` `AAAA` records, preventing IPv4-in-IPv6 parser/socket routing bypasses.

### 3.4 URL Target Guard (`assertPublicHttpsUrl`)

`assertPublicHttpsUrl(url: URL): URL` validates any initial or redirected `URL` object before fetching:

1. Enforces `url.protocol === 'https:'`, `url.port === ''`, `url.username === ''`, `url.password === ''`, `url.hash === ''`.
2. Evaluates `url.hostname`:
   - If bracketed IPv6 (`startsWith('[') && endsWith(']')`) or IPv4 literal: requires `isPublicUnicastIp(url.hostname) === true`.
   - Otherwise: requires `!isBlockedHostname(url.hostname)`.
3. On any SSRF violation (blocked hostname or non-public IP literal), throws `CimdValidationError('SSRF_BLOCKED', 'CIMD target host is not a public HTTPS endpoint')`. On protocol/port/credential/fragment violations during redirects, throws `CimdValidationError('INVALID_REDIRECT', ...)` (see §4.1).

---

## 4. Safe Fetch, Redirects, 64 KB Cap & 5-Second Timeout

All network operations inside `apps/mcp-gateway/src/oauth/cimd.ts` use `fetchFn` (defaulting to global `fetch`, overridden in Node.js 26 by `createNodeSsrfFetch()` from `apps/mcp-gateway/src/node-ssrf-fetch.ts`).

### 4.1 Request & Redirect Loop Invariants

| Parameter | Constant / Value | Invariant |
| :--- | :--- | :--- |
| **Method & Redirect Mode** | `GET`, `redirect: 'manual'` | Never uses automatic redirect following (`follow`). |
| **Outbound Headers** | `Accept: application/json`, `User-Agent: mcp-hub-platform/0.1.0` (`CIMD_USER_AGENT`) | Never forwards caller `Cookie`, `Authorization`, or `Referer` headers. |
| **Max Redirect Hops** | `CIMD_MAX_REDIRECTS = 3` | Allows at most `3` redirect hops (`<= 4` total HTTP requests). Exceeding `3` redirects throws `TOO_MANY_REDIRECTS`. |
| **Allowed 3xx Status Codes** | `301`, `302`, `303`, `307`, `308` | Non-allowlisted 3xx status codes (`300`, `304`, `305`, `306`) throw `INVALID_REDIRECT`. |
| **Redirect Target Validation** | Full hop re-validation | Resolves `Location` via `new URL(location, currentUrl)`. Rejects missing/empty `Location`, lengths `> 2048`, protocol downgrades (`http:` etc.), non-default ports (`port !== ''` or explicit `:443`), userinfo, or fragments (`INVALID_REDIRECT`), and rejects SSRF-blocked hostnames/IPs (`SSRF_BLOCKED`). Always cancels the unused redirect response body immediately. |
| **Original `client_id` Pinning** | `metadata.client_id === originalClientId` | Redirects MAY resolve to an allowed HTTPS location, but the returned JSON document's `client_id` MUST still strictly equal the **original** requested `clientId` (§6). |

### 4.2 End-to-End 5-Second Deadline (`CIMD_FETCH_TIMEOUT_MS = 5_000`)

- A single `AbortController` (`timeoutController`) governs the **entire** fetch lifecycle across DNS resolution, all redirect hops (`0..3`), response headers, and response body streaming.
- Timer scheduled via `setTimeout` (`timeoutMs`, default `CIMD_FETCH_TIMEOUT_MS = 5_000`) sets a `timedOut = true` flag and aborts `timeoutController`; `clearTimeout` is guaranteed in `finally`.
- If the caller supplies `options?.signal`:
  - If `options.signal.aborted` is already `true` before starting, fail immediately with `CimdValidationError('FETCH_ABORTED', 'CIMD metadata fetch was aborted')`.
  - An `abort` listener on `options.signal` aborts a combined request `AbortController` (and is removed in `finally`), ensuring `FETCH_TIMEOUT` is emitted when the 5s deadline fires and `FETCH_ABORTED` is emitted when the caller aborts.

### 4.3 Response Validation & Streaming 64 KB Cap (`CIMD_MAX_PAYLOAD_BYTES = 65_536`)

1. **HTTP Status:** Requires `response.status === 200`; any non-200 non-allowlisted-redirect response cancels `response.body` and throws `CimdValidationError('FETCH_FAILED', ...)`.
2. **Content-Type:** Extracts media type before `;` (`contentType.split(';', 1)[0]?.trim().toLowerCase()`). Requires exact match `'application/json'` (e.g., `'application/json'` and `'application/json; charset=utf-8'` pass; `'text/html'`, `'text/plain'`, or missing header fail). On mismatch, cancels `response.body` and throws `CimdValidationError('INVALID_CONTENT_TYPE', ...)`.
3. **Header Fast-Fail (`Content-Length`):** If `Content-Length` is present and parses as a non-negative base-10 integer `> maxPayloadBytes` (`65_536`), cancels `response.body` immediately and throws `CimdValidationError('PAYLOAD_TOO_LARGE', ...)`.
4. **Streaming Byte Cap:**
   - If `response.body === null`, throws `CimdValidationError('INVALID_METADATA', ...)`.
   - Reads chunks via `const reader = response.body.getReader()`.
   - Before accepting each chunk, verifies `totalBytes + chunk.byteLength <= maxPayloadBytes`. On overflow, calls `await reader.cancel().catch(() => undefined)` immediately and throws `CimdValidationError('PAYLOAD_TOO_LARGE', ...)`.
   - Concatenates chunks into a single `Uint8Array(totalBytes)` (zero `Buffer`), decodes strictly via `new TextDecoder('utf-8', { fatal: true }).decode(bytes)`, and parses via `JSON.parse(text)`. Invalid UTF-8 or JSON `SyntaxError` throws `CimdValidationError('INVALID_METADATA', ...)` without echoing raw body content or V8 parser snippets.

---

## 5. Node.js 26 DNS-Pinning Anti-SSRF Adapter (`apps/mcp-gateway/src/node-ssrf-fetch.ts`)

Because Web-Standard `fetch()` does not expose resolved DNS IP addresses prior to TCP socket connection, relying solely on pre-fetch hostname checks on Node.js 26 leaves a TOCTOU **DNS rebinding** window where an attacker's authoritative DNS server returns a public IP on initial inspection and `127.0.0.1` / `169.254.169.254` when `fetch()` actually connects.

`apps/mcp-gateway/src/node-ssrf-fetch.ts` closes this gap on Podman/VPS deployments while preserving 100% Web-Standards portability across `apps/mcp-gateway/src/oauth/*`, `config.ts`, and `index.ts`:

```text
  cimd.ts (Web Standards)
    │  calls fetchFn(hopUrl, { method: 'GET', redirect: 'manual', signal, headers })
    ▼
  createNodeSsrfFetch() (apps/mcp-gateway/src/node-ssrf-fetch.ts)
    ├─ 1. Validate hopUrl (https:, default port, assertPublicHttpsUrl)
    ├─ 2. Resolve ALL A/AAAA via dns.lookup(hostname, { all: true, verbatim: true })
    ├─ 3. Verify addresses.length > 0 (else DNS_RESOLUTION_FAILED)
    ├─ 4. Verify EVERY address passes isPublicUnicastIp(addr.address) (else SSRF_BLOCKED)
    └─ 5. Open https.request with:
            • hostname: url.hostname (TLS SNI + cert verification)
            • port: 443, rejectUnauthorized: true
            • custom lookup() returning ONLY the pre-validated pinned IP(s)
            • return Web-Standard Response wrapping IncomingMessage via Readable.toWeb
```

### 5.1 Adapter Contract & Wiring

- **Signature:** `createNodeSsrfFetch(options?: NodeSsrfFetchOptions): CimdFetchFn`
  - `NodeSsrfFetchOptions` supports injectable `lookup?: DnsLookupFn` (defaulting to `dns/promises.lookup`) and optional `httpsRequest?: HttpsRequestFn` (defaulting to `node:https.request`) for deterministic offline testing of DNS rebinding, dual-stack mixed public/private answers, IPv6 pinning, and abort propagation.
- **Literal IP Hosts:** If `url.hostname` is already an IPv4 or bracketed IPv6 literal, `createNodeSsrfFetch` validates `isPublicUnicastIp` directly and pins that IP without invoking DNS lookup.
- **Fail-Closed Dual-Stack Rule:** If `lookup(hostname, { all: true, verbatim: true })` returns `[ { address: '93.184.216.34', family: 4 }, { address: '127.0.0.1', family: 4 } ]`, **every** record is checked and the entire request fails closed with `CimdValidationError('SSRF_BLOCKED', ...)` before any TCP connection is attempted.
- **Single-Hop Semantics:** `node:https.request` never follows redirects automatically; 3xx responses are returned directly as Web-Standard `Response` objects (`status`, `headers`, `Readable.toWeb(res)`) so `cimd.ts` executes unified hop validation (§4.1).
- **Abort & Stream Cleanup:** Listening on `init?.signal` destroys the underlying `ClientRequest` immediately; canceling the returned `Response.body` tears down the `IncomingMessage` stream cleanly.
- **Wiring in `apps/mcp-gateway/src/node-server.ts`:**
  - `NodeGatewayServerOptions` adds optional `readonly cimdFetch?: CimdFetchFn`.
  - `createNodeGatewayServer` resolves `const cimdFetch = options?.cimdFetch ?? createNodeSsrfFetch();` and passes `{ config, storage, cimdFetch }` to `(options?.createGatewayApp ?? createApp)({ config, storage, cimdFetch })`.

---

## 6. CIMD Metadata Schema & `OAuthClientRecord` Mapping

`validateCimdMetadata(clientId: string, rawMetadata: unknown, expiresAt?: IsoUtcTimestamp): ResolvedCimdClient` enforces strict structural validation per `draft-ietf-oauth-client-id-metadata-document` and OAuth 2.1:

### 6.1 Required & Forbidden Fields

| Field | Rule | Failure Code |
| :--- | :--- | :--- |
| **Root Value** | Plain non-null, non-array object (`typeof rawMetadata === 'object' && rawMetadata !== null && !Array.isArray(rawMetadata)`). | `INVALID_METADATA` |
| **`client_id`** | Required string; MUST strictly equal (`===`) the original requested `clientId` (even after valid redirects). | `INVALID_METADATA` |
| **`redirect_uris`** | Required non-empty array (`1 <= length <= 32`, `CIMD_MAX_REDIRECT_URIS`). Each item MUST be a valid redirect URI (`1..2048` chars, no whitespace/control chars) satisfying §6.2. | `INVALID_METADATA` |
| **`token_endpoint_auth_method`** | Optional; when defined (`!== undefined`), MUST strictly equal `'none'`. Defaults to `'none'` when omitted. Rejects `'client_secret_post'`, `'client_secret_basic'`, `'private_key_jwt'`, or any other value. | `INVALID_METADATA` |
| **`client_secret`** | **Strictly Forbidden:** Rejects if `'client_secret' in rawMetadata && rawMetadata.client_secret !== undefined` (symmetric secrets are prohibited in CIMD documents). | `INVALID_METADATA` |

### 6.2 `redirect_uris` Validation Rules (OAuth 2.1 / RFC 8252 §7.3)

Each entry in `redirect_uris` MUST pass `new URL(uri)` and satisfy:

1. **No Embedded Credentials or Fragments:** `url.username === '' && url.password === ''`, `url.hash === ''`, and `!uri.includes('#')`.
2. **Permitted Schemes:**
   - **`https:`** — permitted for any valid non-empty HTTPS host (explicit or default port).
   - **`http:`** — permitted **exclusively** for RFC 8252 §7.3 loopback hosts: `url.hostname === 'localhost'`, `url.hostname === '127.0.0.1'`, or `url.hostname === '[::1]'` (with any valid port or omitted port). Non-loopback `http:` URIs (e.g., `http://app.example.com/callback`) MUST be rejected.
   - All other schemes (`javascript:`, `data:`, `file:`, `ftp:`, custom schemes) MUST be rejected with `INVALID_METADATA`.

### 6.3 Optional Validated & Ignored Informational Fields

| Field | Rule When Present (`!== undefined`) | Failure Code |
| :--- | :--- | :--- |
| **`client_name`** | String whose `.trim()` has length `1..256` (`CIMD_MAX_CLIENT_NAME_LENGTH`) and zero ASCII control chars (`\u0000-\u001f`, `\u007f`). Stored trimmed as `clientName`. | `INVALID_METADATA` |
| **`grant_types`** | Non-empty array of strings containing `'authorization_code'`. | `INVALID_METADATA` |
| **`response_types`** | Non-empty array of strings containing `'code'`. | `INVALID_METADATA` |
| **`scope`** | Non-empty string of valid space-delimited RFC 6749 §3.3 scope tokens (each token matching `/^[\x21\x23-\x5B\x5D-\x7E]+$/`, single ASCII space `' '` separators, no leading/trailing/double spaces). | `INVALID_METADATA` |
| **Informational Fields** | Unknown or informational metadata (`logo_uri`, `client_uri`, `contacts`, `policy_uri`, `tos_uri`, `software_id`, `software_version`, etc.) are ignored without failing. | — |

### 6.4 Mapping to `OAuthClientRecord` / `UpsertOAuthClientInput`

Validated CIMD documents map deterministically to the frozen storage contracts in `docs/architecture/mcp-core-contracts.md §3.2–3.3`:

| `ResolvedCimdClient` Field | `OAuthClientRecord` / `UpsertOAuthClientInput` Field | Value |
| :--- | :--- | :--- |
| `clientId` | `clientId` | Validated original `client_id` HTTPS URL |
| `kind` | `kind` | `'cimd'` |
| `clientName` | `clientName` | Trimmed `client_name` (omitted if absent) |
| `redirectUris` | `redirectUris` | Defensive copy of validated `redirect_uris` |
| `scope` | `scope` | Validated `scope` string (omitted if absent) |
| `tokenEndpointAuthMethod` | `tokenEndpointAuthMethod` | `'none'` |
| `expiresAt` | `expiresAt` | Canonical UTC ISO-8601 expiration (`new Date(nowMs + effectiveTtlMs).toISOString()`), omitted when `no-store` / `max-age=0` (and skipped from persistence) |

---

## 7. 1-Hour TTL Cache, Singleflight & Optional `IStorageDriver` Sync

### 7.1 Cache TTL & `Cache-Control` Resolution

- Default TTL is `CIMD_CACHE_TTL_MS = 3_600_000` (1 hour), configurable via `CimdValidatorOptions.cacheTtlMs` (must be a non-negative safe integer; invalid values throw `RangeError` at validator creation).
- Response `Cache-Control` header is parsed case-insensitively across comma-separated directives:
  - If `no-store` is present -> `effectiveTtlMs = 0`.
  - Else if `max-age=<seconds>` (`^\d+$`) is present -> `effectiveTtlMs = maxAgeSeconds === 0 ? 0 : Math.min(defaultTtlMs, maxAgeSeconds * 1000)`.
  - Else -> `effectiveTtlMs = defaultTtlMs`.
- When `effectiveTtlMs === 0` (`no-store`, `max-age=0`, or `cacheTtlMs === 0`), the resolved client is returned with `expiresAt` omitted and is **neither** stored in memory **nor** written to `IStorageDriver`.

### 7.2 Bounded LRU Memory Cache & Injectable Clock

- Memory cache uses a `Map<string, { client: ResolvedCimdClient; expiresAtMs: number }>` bounded by `maxCacheEntries` (default `DEFAULT_CIMD_MAX_CACHE_ENTRIES = 500`, `>= 0`).
- Clock defaults to `Date.now` and is injectable via `now?: () => number` for deterministic expiry tests.
- **Lookup:** On hit with `entry.expiresAtMs > now()`, promotes the entry to most-recently-used (`delete` + `set`) and returns `entry.client`. Expired entries (`entry.expiresAtMs <= now()`) are deleted immediately.
- **Insert:** When `effectiveTtlMs > 0` and `maxCacheEntries > 0`, deletes any prior key for `clientId`, evicts the oldest entry (`cache.keys().next().value`) while `cache.size >= maxCacheEntries`, and inserts `{ client, expiresAtMs: nowMs + effectiveTtlMs }`.
- `validator.clearCache()` clears the in-memory `Map` (without mutating `IStorageDriver`).

### 7.3 Singleflight In-Flight Deduplication

- Concurrent `resolveClient(clientId)` calls for the same `clientId` share a single `Promise<ResolvedCimdClient>` stored in `inFlight: Map<string, Promise<ResolvedCimdClient>>`, cleaned up unconditionally in `finally`.
- **Caller `AbortSignal` Isolation:** If caller A triggers an in-flight resolution and caller B joins the same singleflight entry with its own `options.signal`, caller B awaits `raceWithSignal(sharedPromise, options.signal)` so that B aborting early rejects only B with `FETCH_ABORTED` without poisoning A's shared fetch.
- **Bypassing Cache (`forceRefresh`):** When `options?.forceRefresh === true`, memory and storage cache reads are skipped for that resolution (existing `inFlight` entry is still awaited if one is active, or a fresh fetch is started).

### 7.4 Optional `IStorageDriver` Read-Through & Write-Through

When `options?.storage` (`IStorageDriver`) is supplied:

1. **Non-CIMD Conflict Protection:** Before returning from storage or calling `upsertOAuthClient`, check `const existing = await storage.getOAuthClient(clientId)`. If `existing !== null && existing.kind !== 'cimd'`, fail closed immediately with `CimdValidationError('CIMD_CLIENT_CONFLICT', 'OAuth client_id belongs to a non-CIMD client registration')`. A CIMD resolution MUST NEVER clobber `'dcr'` or `'static'` client records.
2. **Storage Read-Through (on memory miss when `!forceRefresh`):**
   - If `existing !== null && existing.kind === 'cimd'` and `existing.expiresAt !== undefined && existing.expiresAt > nowIso` (lexical ISO-8601 UTC comparison):
     - Reconstruct `ResolvedCimdClient` (verifying `tokenEndpointAuthMethod === 'none'` and `redirectUris.length > 0`; if stored metadata is somehow corrupted/non-conforming, ignore stored entry and re-fetch cleanly).
     - Hydrate memory cache with `expiresAtMs = Math.min(nowMs + defaultTtlMs, Date.parse(existing.expiresAt))` (if `> nowMs`).
     - Return cached client without network fetch.
3. **Storage Write-Through (after successful fetch + validation when `effectiveTtlMs > 0`):**
   - When `forceRefresh` skipped the initial read, perform `getOAuthClient(clientId)` conflict check before writing so `'dcr'`/`'static'` records cannot be overwritten.
   - Persist via `await storage.upsertOAuthClient({ clientId, kind: 'cimd', ...(clientName !== undefined ? { clientName } : {}), redirectUris, ...(scope !== undefined ? { scope } : {}), tokenEndpointAuthMethod: 'none', expiresAt: expiresAtIso, nowIso })`.

---

## 8. Public TypeScript API & Zero-Leakage Error Boundary

### 8.1 Error Hygiene (`CimdValidationError` & `CimdErrorCode`)

```ts
/** Discriminated machine-readable failure codes emitted by CIMD & Anti-SSRF validation. */
export type CimdErrorCode =
  | 'INVALID_CLIENT_ID'
  | 'SSRF_BLOCKED'
  | 'DNS_RESOLUTION_FAILED'
  | 'INVALID_REDIRECT'
  | 'TOO_MANY_REDIRECTS'
  | 'FETCH_TIMEOUT'
  | 'FETCH_ABORTED'
  | 'FETCH_FAILED'
  | 'INVALID_CONTENT_TYPE'
  | 'PAYLOAD_TOO_LARGE'
  | 'INVALID_METADATA'
  | 'CIMD_CLIENT_CONFLICT';

/**
 * Zero-leakage error boundary for CIMD URL, Anti-SSRF, fetch, and metadata validation failures.
 * Never retains a `cause` property and never leaks upstream bodies, headers, DNS answers, or IPs.
 */
export class CimdValidationError extends Error {
  override readonly name = 'CimdValidationError';
  readonly code: CimdErrorCode;

  constructor(code: CimdErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}
```

**Error Hygiene Rules (`8.1`):**
- Constructor MUST NOT accept or forward `{ cause }` to `super(...)`, guaranteeing `'cause' in err === false` and `err.cause === undefined`.
- Error `.message` strings MUST be fixed, sanitized diagnostics containing zero upstream response bodies, zero HTTP headers, zero resolved internal IP addresses, zero DNS records, and zero `SyntaxError` parser snippets.

### 8.2 Exported Constants, Interfaces & Functions

All symbols below use strict TypeScript (`zero any`, `zero {}`, safe under `noUncheckedIndexedAccess: true` and `exactOptionalPropertyTypes`-compatible object construction where omitted optionals are not set to `undefined`):

```ts
// apps/mcp-gateway/src/oauth/ssrf.ts
export function isPublicUnicastIp(ip: string): boolean;
export function isBlockedHostname(hostname: string): boolean;
export function assertPublicHttpsUrl(url: URL): URL;

// apps/mcp-gateway/src/oauth/cimd.ts
export const CIMD_MAX_URL_LENGTH = 2048;
export const CIMD_MAX_REDIRECTS = 3;
export const CIMD_FETCH_TIMEOUT_MS = 5_000;
export const CIMD_MAX_PAYLOAD_BYTES = 64 * 1024;
export const CIMD_CACHE_TTL_MS = 3_600_000;
export const DEFAULT_CIMD_MAX_CACHE_ENTRIES = 500;
export const CIMD_MAX_REDIRECT_URIS = 32;
export const CIMD_MAX_CLIENT_NAME_LENGTH = 256;
export const CIMD_USER_AGENT = 'mcp-hub-platform/0.1.0';

export interface ResolvedCimdClient {
  readonly clientId: string;
  readonly kind: 'cimd';
  readonly clientName?: string;
  readonly redirectUris: readonly string[];
  readonly scope?: string;
  readonly tokenEndpointAuthMethod: 'none';
  readonly expiresAt?: IsoUtcTimestamp;
}

export type CimdFetchFn = (input: string, init?: RequestInit) => Promise<Response>;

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

export interface ResolveCimdClientOptions {
  readonly forceRefresh?: boolean;
  readonly signal?: AbortSignal;
}

export interface ICimdValidator {
  resolveClient(clientId: string, options?: ResolveCimdClientOptions): Promise<ResolvedCimdClient>;
  clearCache(): void;
}

export function isCimdClientId(clientId: string): boolean;
export function parseCimdClientIdUrl(clientId: string): URL;
export function validateCimdMetadata(
  clientId: string,
  rawMetadata: unknown,
  expiresAt?: IsoUtcTimestamp,
): ResolvedCimdClient;
export function createCimdValidator(options?: CimdValidatorOptions): ICimdValidator;
```

```ts
// apps/mcp-gateway/src/node-ssrf-fetch.ts
import type { ClientRequest, IncomingMessage, RequestOptions } from 'node:https';

export interface DnsLookupAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

export type DnsLookupFn = (
  hostname: string,
  options: { readonly all: true; readonly verbatim: true },
) => Promise<readonly DnsLookupAddress[]>;

export type HttpsRequestFn = (
  options: RequestOptions,
  callback: (res: IncomingMessage) => void,
) => ClientRequest;

export interface NodeSsrfFetchOptions {
  readonly lookup?: DnsLookupFn;
  readonly httpsRequest?: HttpsRequestFn;
}

export function createNodeSsrfFetch(options?: NodeSsrfFetchOptions): CimdFetchFn;
```

### 8.3 `apps/mcp-gateway/src/index.ts` & `node-server.ts` Integration

- `GatewayAppOptions` in `apps/mcp-gateway/src/index.ts` adds:
  ```ts
  export interface GatewayAppOptions {
    readonly config?: GatewayConfig;
    readonly storage?: IStorageDriver;
    readonly appBaseUrl?: string;
    readonly scopesSupported?: readonly string[];
    readonly cimdValidator?: ICimdValidator;
    readonly cimdFetch?: CimdFetchFn;
  }
  ```
- Inside `createApp(options?)`, if `options?.cimdValidator` is omitted, `createApp` constructs a default `ICimdValidator` via `createCimdValidator({ ...(options?.storage !== undefined ? { storage: options.storage } : {}), ...(options?.cimdFetch !== undefined ? { fetchFn: options.cimdFetch } : {}) })` ready for `TSK-02.6` without introducing any `node:*` dependency into `index.ts`.
- `apps/mcp-gateway/src/index.ts` re-exports all public symbols from `./oauth/ssrf.js` and `./oauth/cimd.js` (never re-exporting `./node-ssrf-fetch.js`, preserving Web-Standards runtime portability).
- `apps/mcp-gateway/src/node-server.ts` exports `NodeGatewayServerOptions` with `readonly cimdFetch?: CimdFetchFn`, and `createNodeGatewayServer` passes `cimdFetch: options?.cimdFetch ?? createNodeSsrfFetch()` into `createApp`.

### 8.4 Traceability Matrix (`docs/rules/core-invariants.md`)

| `core-invariants.md` Section | Spec Mapping (`cimd-anti-ssrf.md`) |
| :--- | :--- |
| **§2 OAuth 2.1, Universal Client Triad & Anti-SSRF** | §2 (`isCimdClientId`, `parseCimdClientIdUrl` HTTPS-only canonical URL validation), §3 (fail-closed hostname + IPv4/IPv6 CIDR Anti-SSRF blocklist), §4 (`redirect: 'manual'`, `<= 3` validated hops, `64 KB` streaming cap, `5 s` deadline), §5 (Node.js 26 DNS-pinning TOCTOU defense), §6 (`client_id === originalClientId`, HTTPS/loopback `redirect_uris`, `token_endpoint_auth_method: 'none'`, forbidden `client_secret`), §7 (1h TTL cache, singleflight, `IStorageDriver` sync without clobbering `dcr`/`static`). |
| **§4 Secrets, Logging & Memory Hygiene** | §4.1 (never forwarding `Cookie`, `Authorization`, or `Referer`), §8.1 (`CimdValidationError` omits `cause` and never leaks raw bodies, headers, DNS records, or internal IPs). |
| **§6 Isomorphic Portability & Plugin Decoupling** | §1.1, §3, §4, §8.3 (`apps/mcp-gateway/src/oauth/*`, `config.ts`, and `index.ts` remain 100% Web Standards with zero `node:*`, zero `process.env`, zero `Buffer`; Node.js DNS-pinning is isolated in `node-ssrf-fetch.ts` and `node-server.ts`; storage goes strictly through `IStorageDriver`). |

---

## 9. Verification & Coverage Plan

### 9.1 Pre-Implementation Red Tests (`Step 2`)

Before implementation begins, QA authors failing tests in:

- `apps/mcp-gateway/test/ssrf.test.ts`
- `apps/mcp-gateway/test/cimd.test.ts`
- `apps/mcp-gateway/test/node-ssrf-fetch.test.ts`

verifying reproducible failures against the missing modules and exports.

### 9.2 Executable Security & Runtime Test Matrix

1. **CIMD `client_id` URL Contract (`cimd.test.ts`):**
   - Accepts canonical HTTPS URLs with non-root path, query strings, and length up to `2048`.
   - Rejects `http:`, bare origins (`https://example.com`, `https://example.com/`), explicit `:443`, non-443 ports (`:8443`), userinfo (`user:pass@`, bare `@`), fragments (`#frag`, trailing `#`), `> 2048` chars, control characters, backslashes, uppercase hosts, and raw or percent-encoded dot-segments (`/./`, `/../`, `/%2e/`, `/%2E%2E/`, `/.%2e/`).
   - Confirms `isCimdClientId` matches `parseCimdClientIdUrl` syntactic rules while SSRF-targeted HTTPS URLs (`https://localhost/app.json`, `https://127.0.0.1/app.json`) fail with `SSRF_BLOCKED` inside `resolveClient`.
2. **Anti-SSRF Classifier (`ssrf.test.ts`):**
   - Blocked hostnames: empty, whitespace, trailing dots (`example.com.`, `localhost.`), single-label (`localhost`, `redis`, `metadata`), `*.localhost`, `*.local`, `*.internal`, `*.home.arpa`, mixed-case variants, and non-canonical numeric/octal/hex IPv4 hostnames (`127.1`, `0177.0.0.1`, `0x7f.0.0.1`).
   - IPv4 CIDRs: boundary tests inside and outside all 15 blocked CIDRs (`0.0.0.0/8` through `240.0.0.0/4`, including `169.254.169.254`, `100.64.0.1`, `192.168.1.1`, `172.16.0.1`–`172.31.255.255`, vs public IPs like `1.1.1.1`, `93.184.216.34`, `172.32.0.1`, `192.169.0.1`).
   - IPv6 CIDRs: compressed, expanded, uppercase/lowercase, zone ID rejection (`fe80::1%eth0`), embedded dotted-quad (`::ffff:127.0.0.1`, `::127.0.0.1`, `64:ff9b::10.0.0.1`, `2001:db8::192.168.1.1`), and all 18 blocked IPv6 ranges vs public global unicast `2000::/3` addresses (`2606:4700:4700::1111`, `2001:4860:4860::8888`).
3. **Safe Fetch, Redirects, Cap & Timeout (`cimd.test.ts`):**
   - Verifies outbound `GET`, `redirect: 'manual'`, `Accept: application/json`, and `User-Agent: mcp-hub-platform/0.1.0`.
   - Follows `1..3` valid HTTPS redirects (canceling intermediate bodies) and still enforces `metadata.client_id === originalClientId`.
   - Rejects `> 3` redirects (`TOO_MANY_REDIRECTS`), missing `Location` / protocol downgrade / non-allowlisted 3xx `304` (`INVALID_REDIRECT`), redirect to SSRF target (`SSRF_BLOCKED`), non-200 HTTP (`FETCH_FAILED`), non-JSON `Content-Type` (`INVALID_CONTENT_TYPE`), `Content-Length > 65_536` (`PAYLOAD_TOO_LARGE`), chunked stream overflow `> 65_536` canceling reader (`PAYLOAD_TOO_LARGE`), invalid UTF-8 / invalid JSON (`INVALID_METADATA`), 5s deadline expiration (`FETCH_TIMEOUT`), and caller `AbortSignal` (`FETCH_ABORTED`).
4. **Metadata Schema Validation (`cimd.test.ts`):**
   - Validates `client_id` strict equality, `redirect_uris` (`1..32` items, `https:` and RFC 8252 loopback `http://localhost`, `http://127.0.0.1`, `http://[::1]` with/without ports, rejecting non-loopback `http:`, `javascript:`, credentials, fragments), `token_endpoint_auth_method` (`'none'` or omitted; rejects `'client_secret_post'` / `'client_secret_basic'`), forbidden `client_secret`, optional `client_name` / `grant_types` / `response_types` / `scope`, and tolerance of unknown informational fields.
5. **TTL Cache, Singleflight & `IStorageDriver` Sync (`cimd.test.ts`):**
   - Verifies 1-hour default TTL, `Cache-Control: max-age=60` clamping, `Cache-Control: no-store` and `max-age=0` skipping memory and storage caches, LRU eviction at `maxCacheEntries`, `clearCache()`, and `forceRefresh`.
   - Verifies singleflight coalescing of concurrent calls and isolated caller `AbortSignal` handling.
   - Verifies `IStorageDriver` (backed by real `SqliteStorageDriver` `:memory:` or mock) read-through hydration, write-through persistence, and `CIMD_CLIENT_CONFLICT` rejection without overwriting existing `'dcr'` or `'static'` records.
6. **Node.js 26 DNS-Pinning Adapter & Wiring (`node-ssrf-fetch.test.ts`):**
   - Verifies DNS lookup failure (`DNS_RESOLUTION_FAILED`), dual-stack mixed public+private IP rejection (`SSRF_BLOCKED` before socket open), pinned IP connection preserving TLS SNI `servername`, abort handling, and `createNodeGatewayServer` wiring.
7. **Zero-Leakage Error Hygiene & Web-Standards Portability:**
   - Asserts `'cause' in err === false` and absence of raw upstream bodies, headers, DNS answers, and internal IPs on all `CimdValidationError` instances.
   - Static portability test verifies zero `node:*`, zero `process.env`, and zero `Buffer` across `apps/mcp-gateway/src/oauth/**`, `config.ts`, and `index.ts`.
8. **Final Quality Gates:**
   - `npm run build && npm run gate` passes with zero ESLint errors, zero Prettier diffs, clean `tsc --noEmit`, and **100% V8 statement coverage** across `apps/mcp-gateway/src/**`.
   - `npm audit --audit-level=high` exits `0` with zero new runtime dependencies.
