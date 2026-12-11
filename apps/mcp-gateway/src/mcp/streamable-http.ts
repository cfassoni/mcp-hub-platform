import {
  DEFAULT_SKILLS_CACHE_TTL_MS,
  MCP_SKILLS_EXTENSION_ID,
  SKILL_ENTRY_FILENAME,
  SKILL_URI_SCHEME,
  UpstreamClientError,
  buildSkillEntry,
  buildSkillUri,
  isValidSkillName,
  sanitizeUpstreamText,
  type IMcpPlugin,
  type PluginExecutionContext,
  type SkillCacheScope,
  type SkillDefinition,
  type SkillEntry,
  type ToolResult,
} from '@mcphub/core';
import { McpAuthError } from './auth-context.js';
import type { McpPluginDispatchContext, McpPluginDispatchHandler } from './slug-router.js';

export const DEFAULT_MCP_PROTOCOL_VERSION = '2026-07-28' as const;

export const SUPPORTED_MCP_PROTOCOL_VERSIONS = [
  '2026-07-28',
  '2025-11-25',
  '2025-06-18',
  '2025-03-26',
] as const;

export const MCP_PROTOCOL_VERSION_HEADER = 'mcp-protocol-version' as const;
export const MCP_SESSION_ID_HEADER = 'mcp-session-id' as const;
export const MCP_MAX_BODY_BYTES = 1_048_576;
export const DEFAULT_MCP_SESSION_TTL_MS = 3_600_000;
export const DEFAULT_MCP_MAX_SESSIONS = 10_000;
export const DEFAULT_SSE_KEEPALIVE_MS = 25_000;
export const DEFAULT_SKILLS_PAGE_SIZE = 50;
export { DEFAULT_SKILLS_CACHE_TTL_MS };

export type McpProtocolVersion = (typeof SUPPORTED_MCP_PROTOCOL_VERSIONS)[number];

/** Optional SEP-973 icon descriptor surfaced in `initialize.serverInfo.icons`. */
export interface McpServerIcon {
  readonly src: string;
  readonly mimeType?: string;
  readonly sizes?: readonly string[];
}

/** Optional SEP-973 metadata overrides keyed by plugin slug or global defaults. */
export interface McpServerMetadataOverride {
  readonly title?: string;
  readonly description?: string;
  readonly websiteUrl?: string;
  readonly icons?: readonly McpServerIcon[];
}

/** Active MCP Streamable HTTP session bound to `(sessionId, pluginSlug, userId)`. */
export interface McpSessionRecord {
  readonly sessionId: string;
  readonly pluginSlug: string;
  readonly userId: string;
  readonly protocolVersion: McpProtocolVersion;
  readonly createdAtMs: number;
  readonly lastAccessedAtMs: number;
}

/** Session store contract isolating Streamable HTTP sessions by tenant and slug. */
export interface McpSessionStore {
  create(input: {
    readonly pluginSlug: string;
    readonly userId: string;
    readonly protocolVersion: McpProtocolVersion;
  }): McpSessionRecord;
  get(sessionId: string): McpSessionRecord | undefined;
  touch(sessionId: string): McpSessionRecord | undefined;
  delete(sessionId: string): boolean;
  size(): number;
  pruneExpired(): number;
}

/** Options for creating the default in-memory `McpSessionStore`. */
export interface McpSessionStoreOptions {
  readonly ttlMs?: number;
  readonly maxSessions?: number;
  readonly now?: () => number;
  readonly generateSessionId?: () => string;
}

/** Seam injected by `TSK-03.3` to resolve authenticated, decrypted `PluginExecutionContext`. */
export type ResolveExecutionContextFn = (
  ctx: McpPluginDispatchContext,
) => Promise<PluginExecutionContext> | PluginExecutionContext;

/** Result payload returned by SEP-2640 `skills/list`. */
export interface ListSkillsResult {
  readonly skills: readonly SkillEntry[];
  readonly nextCursor?: string;
  readonly ttlMs: number;
  readonly cacheScope: SkillCacheScope;
}

/** Result payload returned by SEP-2640 `skills/get`. */
export interface GetSkillResult {
  readonly skill: SkillEntry;
  readonly ttlMs: number;
  readonly cacheScope: SkillCacheScope;
}

/** Zero-secret structured log event emitted for each `tools/call` dispatch. */
export interface McpToolCallLogEvent {
  readonly ts: string;
  readonly level: 'info' | 'warn';
  readonly event: 'tool_call';
  readonly slug: string;
  readonly tool: string;
  readonly duration_ms: number;
  readonly isError: boolean;
  readonly upstream_status?: number;
  readonly upstream_path?: string;
}

/** Sink receiving structured `tool_call` log events. */
export type McpToolCallLogger = (entry: McpToolCallLogEvent) => void;

/** Configuration options for `createStreamableHttpHandler`. */
export interface StreamableHttpOptions {
  readonly sessionStore?: McpSessionStore;
  readonly resolveExecutionContext?: ResolveExecutionContextFn;
  readonly allowedOrigins?: readonly string[];
  readonly maxBodyBytes?: number;
  readonly serverMetadata?: Readonly<Record<string, McpServerMetadataOverride>>;
  readonly sseKeepaliveMs?: number;
  readonly skillsPageSize?: number;
  readonly skillsCacheTtlMs?: number;
  readonly onToolCall?: McpToolCallLogger;
  readonly now?: () => number;
}

type JsonRpcId = string | number | null;

interface JsonRpcErrorObject {
  readonly code: number;
  readonly message: string;
}

interface JsonRpcResponseObject {
  readonly jsonrpc: '2.0';
  readonly id: JsonRpcId;
  readonly result?: unknown;
  readonly error?: JsonRpcErrorObject;
}

const textEncoder = new TextEncoder();

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function isSupportedProtocolVersion(value: unknown): value is McpProtocolVersion {
  return (
    typeof value === 'string' &&
    (SUPPORTED_MCP_PROTOCOL_VERSIONS as readonly string[]).includes(value)
  );
}

function noStoreJson(
  payload: unknown,
  status: number,
  extraHeaders?: Readonly<Record<string, string>>,
): Response {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
      ...extraHeaders,
    },
  });
}

function errorJson(status: number, error: string, errorDescription: string): Response {
  return noStoreJson({ error, error_description: errorDescription }, status);
}

function jsonRpcErrorResponse(id: JsonRpcId, code: number, message: string): JsonRpcResponseObject {
  return {
    jsonrpc: '2.0',
    id,
    error: { code, message },
  };
}

function parseAcceptMediaTypes(headerValue: string): string[] {
  return headerValue
    .split(',')
    .map((part) => part.split(';')[0]?.trim().toLowerCase() ?? '')
    .filter((type) => type.length > 0);
}

function allowsAnyMediaType(accepted: readonly string[], targets: readonly string[]): boolean {
  return targets.some((target) => accepted.includes(target));
}

function defaultExecutionContext(ctx: McpPluginDispatchContext): PluginExecutionContext {
  return {
    userId: 'anonymous',
    pluginSlug: ctx.slug,
    credentials: null,
    updateCredentials: async () => {},
    signal: ctx.request.signal,
  };
}

/** Creates an in-memory `McpSessionStore` with TTL expiration and bounded capacity eviction. */
export function createMcpSessionStore(options?: McpSessionStoreOptions): McpSessionStore {
  const ttlMs = options?.ttlMs ?? DEFAULT_MCP_SESSION_TTL_MS;
  const maxSessions = options?.maxSessions ?? DEFAULT_MCP_MAX_SESSIONS;
  const now = options?.now ?? (() => Date.now());
  const generateSessionId = options?.generateSessionId ?? (() => crypto.randomUUID());
  const sessions = new Map<string, McpSessionRecord>();

  const isExpired = (record: McpSessionRecord, nowMs: number): boolean =>
    nowMs - record.lastAccessedAtMs > ttlMs;

  const pruneExpired = (): number => {
    const nowMs = now();
    let pruned = 0;
    for (const [sessionId, record] of sessions) {
      if (isExpired(record, nowMs)) {
        sessions.delete(sessionId);
        pruned += 1;
      }
    }
    return pruned;
  };

  const get = (sessionId: string): McpSessionRecord | undefined => {
    const record = sessions.get(sessionId);
    if (record === undefined) {
      return undefined;
    }
    if (isExpired(record, now())) {
      sessions.delete(sessionId);
      return undefined;
    }
    return record;
  };

  return {
    create(input) {
      pruneExpired();
      while (sessions.size >= maxSessions && maxSessions > 0) {
        for (const oldestKey of sessions.keys()) {
          sessions.delete(oldestKey);
          break;
        }
      }
      const nowMs = now();
      const record: McpSessionRecord = {
        sessionId: generateSessionId(),
        pluginSlug: input.pluginSlug,
        userId: input.userId,
        protocolVersion: input.protocolVersion,
        createdAtMs: nowMs,
        lastAccessedAtMs: nowMs,
      };
      sessions.set(record.sessionId, record);
      return record;
    },
    get,
    touch(sessionId) {
      const record = get(sessionId);
      if (record === undefined) {
        return undefined;
      }
      const updated: McpSessionRecord = {
        ...record,
        lastAccessedAtMs: now(),
      };
      sessions.set(sessionId, updated);
      return updated;
    },
    delete(sessionId) {
      return sessions.delete(sessionId);
    },
    size() {
      return sessions.size;
    },
    pruneExpired,
  };
}

function validateRequestHeaders(
  request: Request,
  allowedOrigins: readonly string[] | undefined,
): Response | undefined {
  if (allowedOrigins !== undefined && allowedOrigins.length > 0) {
    const origin = request.headers.get('origin');
    if (origin !== null && !allowedOrigins.includes(origin)) {
      return errorJson(403, 'forbidden_origin', 'Origin not allowed');
    }
  }

  const protocolHeader = request.headers.get(MCP_PROTOCOL_VERSION_HEADER);
  if (protocolHeader !== null && !isSupportedProtocolVersion(protocolHeader)) {
    return errorJson(400, 'unsupported_protocol_version', 'Unsupported MCP-Protocol-Version');
  }

  const acceptHeader = request.headers.get('accept');
  if (request.method === 'POST' && acceptHeader !== null) {
    const accepted = parseAcceptMediaTypes(acceptHeader);
    if (
      !allowsAnyMediaType(accepted, [
        'application/json',
        'text/event-stream',
        'application/*',
        'text/*',
        '*/*',
      ])
    ) {
      return errorJson(
        406,
        'not_acceptable',
        'Accept header must allow application/json or text/event-stream',
      );
    }
  }

  if (request.method === 'GET') {
    const accepted = acceptHeader !== null ? parseAcceptMediaTypes(acceptHeader) : [];
    if (!allowsAnyMediaType(accepted, ['text/event-stream', 'text/*', '*/*'])) {
      return errorJson(406, 'not_acceptable', 'Accept header must allow text/event-stream');
    }
  }

  return undefined;
}

function requireValidSession(
  request: Request,
  sessionStore: McpSessionStore,
  slug: string,
  userId: string,
): { readonly session: McpSessionRecord } | { readonly errorResponse: Response } {
  const sessionId = request.headers.get(MCP_SESSION_ID_HEADER)?.trim();
  if (!sessionId) {
    return {
      errorResponse: errorJson(400, 'missing_session_id', 'MCP-Session-Id header is required'),
    };
  }

  const session = sessionStore.get(sessionId);
  if (session === undefined || session.pluginSlug !== slug || session.userId !== userId) {
    return {
      errorResponse: errorJson(404, 'session_not_found', 'MCP session not found or expired'),
    };
  }

  return { session: sessionStore.touch(sessionId) ?? session };
}

async function readBoundedJsonBody(
  request: Request,
  maxBodyBytes: number,
): Promise<{ readonly parsed: unknown } | { readonly errorResponse: Response }> {
  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader !== null) {
    const declaredLength = Number(contentLengthHeader);
    if (Number.isFinite(declaredLength) && declaredLength > maxBodyBytes) {
      return {
        errorResponse: errorJson(413, 'payload_too_large', 'Request body exceeds maximum size'),
      };
    }
  }

  if (request.body === null) {
    return {
      errorResponse: noStoreJson(jsonRpcErrorResponse(null, -32700, 'Parse error'), 400),
    };
  }

  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  for (;;) {
    const { done, value } = await reader.read();
    if (done) {
      break;
    }
    totalBytes += value.byteLength;
    if (totalBytes > maxBodyBytes) {
      await reader.cancel();
      return {
        errorResponse: errorJson(413, 'payload_too_large', 'Request body exceeds maximum size'),
      };
    }
    chunks.push(value);
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  try {
    const decoded = new TextDecoder('utf-8', { fatal: true }).decode(combined);
    return { parsed: JSON.parse(decoded) as unknown };
  } catch {
    return {
      errorResponse: noStoreJson(jsonRpcErrorResponse(null, -32700, 'Parse error'), 400),
    };
  }
}

function handleGetSseStream(
  request: Request,
  session: McpSessionRecord,
  sseKeepaliveMs: number,
): Response {
  let closed = false;
  let keepaliveTimer: ReturnType<typeof setInterval> | undefined;
  let streamController: ReadableStreamDefaultController<Uint8Array> | undefined;

  const cleanup = (closeController: boolean): void => {
    if (!closed) {
      closed = true;
      if (keepaliveTimer !== undefined) {
        clearInterval(keepaliveTimer);
        keepaliveTimer = undefined;
      }
      request.signal.removeEventListener('abort', onAbort);
      if (closeController) {
        streamController?.close();
      }
    }
  };

  const onAbort = (): void => {
    cleanup(true);
  };

  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      streamController = controller;
      if (request.signal.aborted) {
        cleanup(true);
        return;
      }
      request.signal.addEventListener('abort', onAbort, { once: true });
      if (sseKeepaliveMs > 0) {
        keepaliveTimer = setInterval(() => {
          if (closed) {
            return;
          }
          try {
            controller.enqueue(textEncoder.encode(': keepalive\n\n'));
          } catch {
            cleanup(false);
          }
        }, sseKeepaliveMs);
      }
    },
    cancel() {
      cleanup(false);
    },
  });

  return new Response(stream, {
    status: 200,
    headers: {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-cache, no-transform',
      [MCP_SESSION_ID_HEADER]: session.sessionId,
      [MCP_PROTOCOL_VERSION_HEADER]: session.protocolVersion,
    },
  });
}

function extractValidId(item: Record<string, unknown>): JsonRpcId {
  const id = item['id'];
  return typeof id === 'string' || typeof id === 'number' || id === null ? id : null;
}

function defaultToolCallLogger(entry: McpToolCallLogEvent): void {
  const serialized = JSON.stringify(entry);
  if (entry.level === 'warn') {
    console.warn(serialized);
    return;
  }
  console.info(serialized);
}

function extractSafeEndpointPath(rawEndpoint: string): string {
  const sanitized = sanitizeUpstreamText(rawEndpoint).trim();
  if (URL.canParse(sanitized)) {
    return new URL(sanitized).pathname;
  }
  return sanitized.replace(/[?#].*$/, '');
}

async function executeToolSafely(
  tool: { execute(args: Readonly<Record<string, unknown>>): Promise<ToolResult> },
  args: Readonly<Record<string, unknown>>,
): Promise<{
  readonly result: ToolResult;
  readonly upstreamError?: UpstreamClientError;
}> {
  try {
    return { result: await tool.execute(args) };
  } catch (err) {
    const text = err instanceof Error ? sanitizeUpstreamText(err.message) : 'Tool execution failed';
    return {
      result: {
        content: [{ type: 'text', text }],
        isError: true,
      },
      ...(err instanceof UpstreamClientError ? { upstreamError: err } : {}),
    };
  }
}

function sanitizeErrorMessage(err: unknown): string {
  if (err instanceof Error) {
    return sanitizeUpstreamText(err.message) || 'Internal error';
  }
  return 'Internal error';
}

function isStringRecord(value: unknown): value is Record<string, string> {
  return isPlainObject(value) && Object.values(value).every((entry) => typeof entry === 'string');
}

function encodeSkillsCursor(offset: number): string {
  const raw = `o:${String(offset)}`;
  return btoa(raw).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function parseSkillsCursorOffset(cursor: string): number | null {
  if (cursor.length === 0 || !/^[A-Za-z0-9_-]+$/.test(cursor)) {
    return null;
  }
  const base64 = cursor.replace(/-/g, '+').replace(/_/g, '/');
  const padLength = (4 - (base64.length % 4)) % 4;
  const padded = `${base64}${'='.repeat(padLength)}`;
  let decoded: string;
  try {
    decoded = atob(padded);
  } catch {
    return null;
  }
  const match = /^o:(\d+)$/.exec(decoded);
  if (match === null) {
    return null;
  }
  const offset = Number(match[1]);
  return Number.isSafeInteger(offset) ? offset : null;
}

function isValidSkillEntryUri(uri: string): boolean {
  const suffix = `/${SKILL_ENTRY_FILENAME}`;
  if (!uri.startsWith(SKILL_URI_SCHEME) || !uri.endsWith(suffix)) {
    return false;
  }
  const skillName = uri.slice(SKILL_URI_SCHEME.length, uri.length - suffix.length);
  return isValidSkillName(skillName);
}

async function loadValidatedSkills(
  registerSkills: NonNullable<IMcpPlugin['registerSkills']>,
  execCtx: PluginExecutionContext,
): Promise<readonly SkillDefinition[]> {
  const definitions = await registerSkills(execCtx);
  const seenNames = new Set<string>();
  const seenUris = new Set<string>();
  for (const def of definitions) {
    if (seenNames.has(def.name) || seenUris.has(def.uri)) {
      throw new Error(`Duplicate skill definition: "${def.name}"`);
    }
    seenNames.add(def.name);
    seenUris.add(def.uri);
  }
  return definitions;
}

async function dispatchJsonRpcMethod(
  method: string,
  id: JsonRpcId,
  params: unknown,
  dispatchCtx: McpPluginDispatchContext,
  execCtx: PluginExecutionContext,
  sessionStore: McpSessionStore,
  serverMetadata: Readonly<Record<string, McpServerMetadataOverride>> | undefined,
  skillsPageSize: number,
  skillsCacheTtlMs: number,
  onToolCall: McpToolCallLogger,
  now: () => number,
): Promise<{
  readonly response: JsonRpcResponseObject;
  readonly createdSession?: McpSessionRecord;
}> {
  const { plugin, slug } = dispatchCtx;

  if (method === 'initialize') {
    const requestedVersion = isPlainObject(params) ? params['protocolVersion'] : undefined;
    const protocolVersion = isSupportedProtocolVersion(requestedVersion)
      ? requestedVersion
      : DEFAULT_MCP_PROTOCOL_VERSION;
    const createdSession = sessionStore.create({
      pluginSlug: slug,
      userId: execCtx.userId,
      protocolVersion,
    });
    const override = serverMetadata?.[slug];
    const serverInfo = {
      name: plugin.metadata.slug,
      version: plugin.metadata.version,
      title: override?.title ?? plugin.metadata.name,
      description: override?.description ?? plugin.metadata.description,
      ...(override?.websiteUrl !== undefined ? { websiteUrl: override.websiteUrl } : {}),
      ...(override?.icons !== undefined ? { icons: override.icons } : {}),
    };

    const hasSkills = typeof plugin.registerSkills === 'function';

    return {
      createdSession,
      response: {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion,
          capabilities: {
            resources: { listChanged: false },
            tools: { listChanged: false },
            prompts: { listChanged: false },
            ...(hasSkills
              ? { extensions: { [MCP_SKILLS_EXTENSION_ID]: { directoryRead: false } } }
              : {}),
          },
          serverInfo,
        },
      },
    };
  }

  if (method === 'ping') {
    return { response: { jsonrpc: '2.0', id, result: {} } };
  }

  if (method === 'resources/list') {
    try {
      const items = await plugin.registerResources(execCtx);
      return {
        response: {
          jsonrpc: '2.0',
          id,
          result: {
            resources: items.map(({ uri, name, description, mimeType }) => ({
              uri,
              name,
              ...(description !== undefined ? { description } : {}),
              ...(mimeType !== undefined ? { mimeType } : {}),
            })),
          },
        },
      };
    } catch (err) {
      return { response: jsonRpcErrorResponse(id, -32603, sanitizeErrorMessage(err)) };
    }
  }

  if (method === 'resources/read') {
    if (!isPlainObject(params) || typeof params['uri'] !== 'string' || params['uri'].length === 0) {
      return { response: jsonRpcErrorResponse(id, -32602, 'Invalid params') };
    }
    try {
      const uri = params['uri'];
      if (uri.startsWith(SKILL_URI_SCHEME)) {
        if (typeof plugin.registerSkills !== 'function') {
          return { response: jsonRpcErrorResponse(id, -32002, 'Resource not found') };
        }
        const definitions = await loadValidatedSkills(plugin.registerSkills, execCtx);
        for (const skill of definitions) {
          for (const file of skill.files) {
            if (buildSkillUri(skill.name, file.path) === uri) {
              return {
                response: {
                  jsonrpc: '2.0',
                  id,
                  result: {
                    contents: [{ uri, mimeType: file.mimeType, text: file.text }],
                  },
                },
              };
            }
          }
        }
        return { response: jsonRpcErrorResponse(id, -32002, 'Resource not found') };
      }
      const items = await plugin.registerResources(execCtx);
      const resource = items.find((item) => item.uri === uri);
      if (resource === undefined) {
        return { response: jsonRpcErrorResponse(id, -32002, 'Resource not found') };
      }
      const contents = await resource.read(uri);
      return { response: { jsonrpc: '2.0', id, result: { contents } } };
    } catch (err) {
      return { response: jsonRpcErrorResponse(id, -32603, sanitizeErrorMessage(err)) };
    }
  }

  if (method === 'tools/list') {
    try {
      const items = await plugin.registerTools(execCtx);
      return {
        response: {
          jsonrpc: '2.0',
          id,
          result: {
            tools: items.map(({ name, title, description, inputSchema, annotations }) => ({
              name,
              ...(title !== undefined ? { title } : {}),
              description,
              inputSchema,
              ...(annotations !== undefined ? { annotations } : {}),
            })),
          },
        },
      };
    } catch (err) {
      return { response: jsonRpcErrorResponse(id, -32603, sanitizeErrorMessage(err)) };
    }
  }

  if (method === 'tools/call') {
    if (
      !isPlainObject(params) ||
      typeof params['name'] !== 'string' ||
      params['name'].length === 0 ||
      (params['arguments'] !== undefined && !isPlainObject(params['arguments']))
    ) {
      return { response: jsonRpcErrorResponse(id, -32602, 'Invalid params') };
    }
    const toolName = params['name'];
    const startedAtMs = now();
    const emitToolCall = (isError: boolean, upstreamError?: UpstreamClientError): void => {
      const finishedAtMs = now();
      onToolCall({
        ts: new Date(finishedAtMs).toISOString(),
        level: isError ? 'warn' : 'info',
        event: 'tool_call',
        slug,
        tool: toolName,
        duration_ms: Math.max(0, finishedAtMs - startedAtMs),
        isError,
        ...(upstreamError !== undefined
          ? {
              upstream_status: upstreamError.status,
              upstream_path: extractSafeEndpointPath(upstreamError.upstreamEndpoint),
            }
          : {}),
      });
    };

    try {
      const items = await plugin.registerTools(execCtx);
      const tool = items.find((item) => item.name === toolName);
      if (tool === undefined) {
        return { response: jsonRpcErrorResponse(id, -32602, 'Invalid params') };
      }
      const { result, upstreamError } = await executeToolSafely(tool, params['arguments'] ?? {});
      emitToolCall(result.isError === true, upstreamError);
      return { response: { jsonrpc: '2.0', id, result } };
    } catch (err) {
      emitToolCall(true, err instanceof UpstreamClientError ? err : undefined);
      return { response: jsonRpcErrorResponse(id, -32603, sanitizeErrorMessage(err)) };
    }
  }

  if (method === 'prompts/list') {
    try {
      const items = await plugin.registerPrompts(execCtx);
      return {
        response: {
          jsonrpc: '2.0',
          id,
          result: {
            prompts: items.map(({ name, title, description, arguments: promptArgs }) => ({
              name,
              ...(title !== undefined ? { title } : {}),
              ...(description !== undefined ? { description } : {}),
              ...(promptArgs !== undefined ? { arguments: promptArgs } : {}),
            })),
          },
        },
      };
    } catch (err) {
      return { response: jsonRpcErrorResponse(id, -32603, sanitizeErrorMessage(err)) };
    }
  }

  if (method === 'prompts/get') {
    if (
      !isPlainObject(params) ||
      typeof params['name'] !== 'string' ||
      params['name'].length === 0 ||
      (params['arguments'] !== undefined && !isStringRecord(params['arguments']))
    ) {
      return { response: jsonRpcErrorResponse(id, -32602, 'Invalid params') };
    }
    try {
      const items = await plugin.registerPrompts(execCtx);
      const prompt = items.find((item) => item.name === params['name']);
      if (prompt === undefined) {
        return { response: jsonRpcErrorResponse(id, -32602, 'Invalid params') };
      }
      const result = await prompt.get(params['arguments'] ?? {});
      return { response: { jsonrpc: '2.0', id, result } };
    } catch (err) {
      return { response: jsonRpcErrorResponse(id, -32603, sanitizeErrorMessage(err)) };
    }
  }

  if (method === 'skills/list') {
    if (typeof plugin.registerSkills !== 'function') {
      return { response: jsonRpcErrorResponse(id, -32601, 'Method not found') };
    }
    if (params !== undefined && !isPlainObject(params)) {
      return { response: jsonRpcErrorResponse(id, -32602, 'Invalid params') };
    }
    let offset = 0;
    const rawCursor = isPlainObject(params) ? params['cursor'] : undefined;
    if (rawCursor !== undefined) {
      if (typeof rawCursor !== 'string') {
        return { response: jsonRpcErrorResponse(id, -32602, 'Invalid params') };
      }
      const parsedOffset = parseSkillsCursorOffset(rawCursor);
      if (parsedOffset === null) {
        return { response: jsonRpcErrorResponse(id, -32602, 'Invalid params') };
      }
      offset = parsedOffset;
    }
    try {
      const definitions = await loadValidatedSkills(plugin.registerSkills, execCtx);
      const entries = definitions.map((def) => buildSkillEntry(def));
      if (rawCursor !== undefined && offset >= entries.length) {
        return { response: jsonRpcErrorResponse(id, -32602, 'Invalid params') };
      }
      const pageEntries = entries.slice(offset, offset + skillsPageSize);
      const nextOffset = offset + skillsPageSize;
      const nextCursor = nextOffset < entries.length ? encodeSkillsCursor(nextOffset) : undefined;
      const cacheScope: SkillCacheScope = definitions.some((def) => def.cacheScope === 'private')
        ? 'private'
        : 'public';
      const result: ListSkillsResult = {
        skills: pageEntries,
        ...(nextCursor !== undefined ? { nextCursor } : {}),
        ttlMs: skillsCacheTtlMs,
        cacheScope,
      };
      return { response: { jsonrpc: '2.0', id, result } };
    } catch (err) {
      return { response: jsonRpcErrorResponse(id, -32603, sanitizeErrorMessage(err)) };
    }
  }

  if (method === 'skills/get') {
    if (typeof plugin.registerSkills !== 'function') {
      return { response: jsonRpcErrorResponse(id, -32601, 'Method not found') };
    }
    if (
      !isPlainObject(params) ||
      typeof params['uri'] !== 'string' ||
      !isValidSkillEntryUri(params['uri'])
    ) {
      return { response: jsonRpcErrorResponse(id, -32602, 'Invalid params') };
    }
    try {
      const definitions = await loadValidatedSkills(plugin.registerSkills, execCtx);
      const matched = definitions.find((def) => def.uri === params['uri']);
      if (matched === undefined) {
        return { response: jsonRpcErrorResponse(id, -32602, 'Skill not found') };
      }
      const result: GetSkillResult = {
        skill: buildSkillEntry(matched),
        ttlMs: skillsCacheTtlMs,
        cacheScope: matched.cacheScope ?? 'public',
      };
      return { response: { jsonrpc: '2.0', id, result } };
    } catch (err) {
      return { response: jsonRpcErrorResponse(id, -32603, sanitizeErrorMessage(err)) };
    }
  }

  return { response: jsonRpcErrorResponse(id, -32601, 'Method not found') };
}

function shouldRespondWithSse(request: Request): boolean {
  const accepted = parseAcceptMediaTypes(request.headers.get('accept') ?? '');
  return (
    allowsAnyMediaType(accepted, ['text/event-stream', 'text/*']) &&
    !allowsAnyMediaType(accepted, ['application/json', 'application/*', '*/*'])
  );
}

/**
 * Creates an isomorphic Web Standards Streamable HTTP (`MCP 2026-07-28` + `SEP-973`)
 * dispatch handler compatible with `registerMcpSlugRouter`.
 */
export function createStreamableHttpHandler(
  options?: StreamableHttpOptions,
): McpPluginDispatchHandler {
  const sessionStore = options?.sessionStore ?? createMcpSessionStore();
  const resolveExecutionContext = options?.resolveExecutionContext ?? defaultExecutionContext;
  const maxBodyBytes = options?.maxBodyBytes ?? MCP_MAX_BODY_BYTES;
  const sseKeepaliveMs = options?.sseKeepaliveMs ?? DEFAULT_SSE_KEEPALIVE_MS;
  const rawPageSize = options?.skillsPageSize ?? DEFAULT_SKILLS_PAGE_SIZE;
  const skillsPageSize =
    Number.isSafeInteger(rawPageSize) && rawPageSize >= 1 ? rawPageSize : DEFAULT_SKILLS_PAGE_SIZE;
  const skillsCacheTtlMs = options?.skillsCacheTtlMs ?? DEFAULT_SKILLS_CACHE_TTL_MS;
  const onToolCall = options?.onToolCall ?? defaultToolCallLogger;
  const now = options?.now ?? (() => Date.now());

  return async (dispatchCtx) => {
    const { request, slug } = dispatchCtx;
    const headerError = validateRequestHeaders(request, options?.allowedOrigins);
    if (headerError !== undefined) {
      return headerError;
    }

    let execCtx: PluginExecutionContext;
    try {
      execCtx = await resolveExecutionContext(dispatchCtx);
    } catch (error) {
      if (error instanceof McpAuthError) {
        return error.response;
      }
      throw error;
    }

    if (request.method === 'DELETE') {
      const sessionResult = requireValidSession(request, sessionStore, slug, execCtx.userId);
      if ('errorResponse' in sessionResult) {
        return sessionResult.errorResponse;
      }
      sessionStore.delete(sessionResult.session.sessionId);
      return new Response(null, {
        status: 204,
        headers: { 'cache-control': 'no-store' },
      });
    }

    if (request.method === 'GET') {
      const sessionResult = requireValidSession(request, sessionStore, slug, execCtx.userId);
      if ('errorResponse' in sessionResult) {
        return sessionResult.errorResponse;
      }
      return handleGetSseStream(request, sessionResult.session, sseKeepaliveMs);
    }

    const contentType = request.headers.get('content-type')?.split(';')[0]?.trim().toLowerCase();
    if (contentType !== 'application/json') {
      return errorJson(415, 'unsupported_media_type', 'Content-Type must be application/json');
    }

    const bodyResult = await readBoundedJsonBody(request, maxBodyBytes);
    if ('errorResponse' in bodyResult) {
      return bodyResult.errorResponse;
    }

    const { parsed } = bodyResult;
    const isBatch = Array.isArray(parsed);
    if ((!isBatch && !isPlainObject(parsed)) || (isBatch && parsed.length === 0)) {
      return noStoreJson(jsonRpcErrorResponse(null, -32600, 'Invalid Request'), 400);
    }

    const items: unknown[] = isBatch ? parsed : [parsed];
    const hasInitialize = items.some(
      (item) => isPlainObject(item) && item['jsonrpc'] === '2.0' && item['method'] === 'initialize',
    );

    if (hasInitialize && (isBatch || request.headers.get(MCP_SESSION_ID_HEADER) !== null)) {
      return noStoreJson(jsonRpcErrorResponse(null, -32600, 'Invalid Request'), 400);
    }

    let activeSession: McpSessionRecord | undefined;
    if (!hasInitialize) {
      const sessionResult = requireValidSession(request, sessionStore, slug, execCtx.userId);
      if ('errorResponse' in sessionResult) {
        return sessionResult.errorResponse;
      }
      activeSession = sessionResult.session;
    }

    const results = await Promise.all(
      items.map(async (item): Promise<JsonRpcResponseObject | undefined> => {
        if (!isPlainObject(item) || item['jsonrpc'] !== '2.0') {
          return jsonRpcErrorResponse(
            isPlainObject(item) ? extractValidId(item) : null,
            -32600,
            'Invalid Request',
          );
        }

        if (typeof item['method'] === 'string' && item['method'].length > 0) {
          if (!('id' in item)) {
            return undefined;
          }
          const id = extractValidId(item);
          const dispatched = await dispatchJsonRpcMethod(
            item['method'],
            id,
            item['params'],
            dispatchCtx,
            execCtx,
            sessionStore,
            options?.serverMetadata,
            skillsPageSize,
            skillsCacheTtlMs,
            onToolCall,
            now,
          );
          if (dispatched.createdSession !== undefined) {
            activeSession = dispatched.createdSession;
          }
          return dispatched.response;
        }

        if ('id' in item && ('result' in item || 'error' in item)) {
          return undefined;
        }

        return jsonRpcErrorResponse(extractValidId(item), -32600, 'Invalid Request');
      }),
    );
    const responses = results.filter(
      (entry): entry is JsonRpcResponseObject => entry !== undefined,
    );

    const sessionHeaders: Record<string, string> =
      activeSession !== undefined
        ? {
            [MCP_SESSION_ID_HEADER]: activeSession.sessionId,
            [MCP_PROTOCOL_VERSION_HEADER]: activeSession.protocolVersion,
          }
        : {};

    if (responses.length === 0) {
      return new Response(null, {
        status: 202,
        headers: {
          'cache-control': 'no-store',
          ...sessionHeaders,
        },
      });
    }

    const payload = isBatch ? responses : responses[0];
    if (shouldRespondWithSse(request)) {
      const bodyStream = new ReadableStream<Uint8Array>({
        start(controller) {
          controller.enqueue(
            textEncoder.encode(`event: message\ndata: ${JSON.stringify(payload)}\n\n`),
          );
          controller.close();
        },
      });
      return new Response(bodyStream, {
        status: 200,
        headers: {
          'content-type': 'text/event-stream; charset=utf-8',
          'cache-control': 'no-cache, no-transform',
          ...sessionHeaders,
        },
      });
    }

    return noStoreJson(payload, 200, sessionHeaders);
  };
}
