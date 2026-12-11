import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import process from 'node:process';
import { Readable } from 'node:stream';
import type { IMcpPlugin } from '@mcphub/core';
import { createFiaInvestPlugin, type UpstreamTelemetryEvent } from '@mcphub/plugin-fiainvest';
import { createSqliteStorageDriver, type SqliteStorageDriver } from '@mcphub/storage-sqlite';
import type { Hono } from 'hono';
import {
  parseGatewayConfig,
  resolvePublicUrl,
  type GatewayConfig,
  type GatewayEnvInput,
} from './config.js';
import { createApp, type GatewayAppOptions } from './index.js';
import { createNodeSsrfFetch } from './node-ssrf-fetch.js';
import type { CimdFetchFn } from './oauth/cimd.js';

/** Minimal signal event emitter interface compatible with `node:process`. */
export interface SignalTarget {
  on(event: 'SIGINT' | 'SIGTERM', listener: () => void): unknown;
  off(event: 'SIGINT' | 'SIGTERM', listener: () => void): unknown;
}

/** Options for starting the Node.js 26 HTTP server adapter. */
export interface NodeGatewayServerOptions {
  readonly env?: GatewayEnvInput;
  readonly plugins?: readonly IMcpPlugin[];
  readonly createGatewayApp?: (options: GatewayAppOptions) => Hono;
  readonly cimdFetch?: CimdFetchFn;
}

/** Running Node.js 26 gateway HTTP server and SQLite driver lifecycle handle. */
export interface NodeGatewayServerHandle {
  readonly config: GatewayConfig;
  readonly storage: SqliteStorageDriver;
  readonly server: Server;
  readonly port: number;
  stop(): Promise<void>;
}

/**
 * Converts a Node.js `IncomingMessage` into a Web-Standard `Request` whose URL is derived
 * exclusively from the configured authoritative `APP_BASE_URL` origin.
 */
export function createNodeRequest(
  req: IncomingMessage,
  appBaseUrl: string,
  signal?: AbortSignal,
): Request {
  const targetUrl = resolvePublicUrl(appBaseUrl, req.url ?? '/');
  const headers = new Headers();

  for (const [key, value] of Object.entries(req.headers)) {
    if (Array.isArray(value)) {
      for (const entry of value) {
        headers.append(key, entry);
      }
    } else if (value !== undefined) {
      headers.set(key, value);
    }
  }

  const method = req.method ?? 'GET';
  if (method === 'GET' || method === 'HEAD') {
    return new Request(targetUrl, {
      method,
      headers,
      ...(signal !== undefined ? { signal } : {}),
    });
  }

  const bodyStream = Readable.toWeb(req) as unknown as BodyInit;
  const init: RequestInit & { duplex: 'half' } = {
    method,
    headers,
    body: bodyStream,
    duplex: 'half',
    ...(signal !== undefined ? { signal } : {}),
  };
  return new Request(targetUrl, init);
}

/**
 * Writes a Web-Standard `Response` to a Node.js `ServerResponse`, preserving multiple
 * `Set-Cookie` headers and omitting response body streaming on `HEAD` requests.
 */
export async function writeNodeResponse(
  response: Response,
  res: ServerResponse,
  method?: string,
): Promise<void> {
  if (res.headersSent || res.writableEnded || res.destroyed) {
    await response.body?.cancel().catch(() => {});
    return;
  }

  res.statusCode = response.status;

  response.headers.forEach((value, key) => {
    if (key !== 'set-cookie') {
      res.setHeader(key, value);
    }
  });

  const setCookies = response.headers.getSetCookie();
  if (setCookies.length > 0) {
    res.setHeader('set-cookie', setCookies);
  }

  const isSse =
    response.headers.get('content-type')?.toLowerCase().includes('text/event-stream') ?? false;
  if (isSse) {
    res.setTimeout?.(0);
    res.flushHeaders?.();
  }

  if (method === 'HEAD' || response.body === null) {
    if (!res.writableEnded) {
      res.end();
    }
    return;
  }

  const reader = response.body.getReader();
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) {
        break;
      }
      if (res.writableEnded || res.destroyed) {
        await reader.cancel().catch(() => {});
        break;
      }
      res.write(value);
      if (res.writableEnded || res.destroyed) {
        await reader.cancel().catch(() => {});
        break;
      }
    }
  } finally {
    reader.releaseLock();
  }

  if (!res.writableEnded && !res.destroyed) {
    res.end();
  }
}

/** Structured zero-secret log event emitted for plugin upstream telemetry. */
export interface UpstreamTelemetryLogEvent {
  readonly ts: string;
  readonly level: 'warn';
  readonly event: 'upstream_telemetry';
  readonly slug: string;
  readonly telemetry_type: UpstreamTelemetryEvent['type'];
  readonly endpoint_path: string;
  readonly status?: number;
  readonly cooldown_seconds?: number;
  readonly active_count?: number;
  readonly queue_depth?: number;
  readonly duration_ms?: number;
}

/**
 * Formats plugin {@link UpstreamTelemetryEvent} notifications as structured
 * zero-secret JSON logs for the Node.js gateway server.
 */
export function createUpstreamTelemetryLogger(
  slug: string,
  sink: (entry: UpstreamTelemetryLogEvent) => void = (entry) => {
    console.warn(JSON.stringify(entry));
  },
): (event: UpstreamTelemetryEvent) => void {
  return (telemetry) => {
    sink({
      ts: new Date(telemetry.timestampMs).toISOString(),
      level: 'warn',
      event: 'upstream_telemetry',
      slug,
      telemetry_type: telemetry.type,
      endpoint_path: telemetry.endpointPath.replace(/[?#].*$/, ''),
      ...(telemetry.status !== undefined ? { status: telemetry.status } : {}),
      ...(telemetry.cooldownSeconds !== undefined
        ? { cooldown_seconds: telemetry.cooldownSeconds }
        : {}),
      ...(telemetry.activeCount !== undefined ? { active_count: telemetry.activeCount } : {}),
      ...(telemetry.queueDepth !== undefined ? { queue_depth: telemetry.queueDepth } : {}),
      ...(telemetry.durationMs !== undefined ? { duration_ms: telemetry.durationMs } : {}),
    });
  };
}

/**
 * Validates gateway configuration, initializes `SqliteStorageDriver` WAL migrations,
 * and binds the Node.js 26 HTTP server adapter for `@mcphub/gateway`.
 */
export async function createNodeGatewayServer(
  options?: NodeGatewayServerOptions,
): Promise<NodeGatewayServerHandle> {
  const config = parseGatewayConfig(options?.env ?? process.env);
  const storage = createSqliteStorageDriver({ filename: config.sqlitePath });

  try {
    await storage.migrate();
    const cimdFetch = options?.cimdFetch ?? createNodeSsrfFetch();
    const plugins = options?.plugins ?? [
      createFiaInvestPlugin({
        onTelemetry: createUpstreamTelemetryLogger('fiainvest'),
      }),
    ];
    const app = (options?.createGatewayApp ?? createApp)({
      config,
      storage,
      cimdFetch,
      plugins,
      defaultPluginSlug: plugins[0]?.metadata.slug,
      streamableHttp: true,
    });

    const server = createServer((req, res) => {
      const startedAt = Date.now();
      const method = req.method ?? 'GET';
      const pathOnly = (req.url ?? '/').split('?', 1)[0] ?? '/';
      const abortController = new AbortController();
      const onClose = (): void => {
        if (!res.writableEnded) {
          abortController.abort();
        }
      };
      const onAbort = (): void => {
        abortController.abort();
      };
      res.on('close', onClose);
      req.on('aborted', onAbort);

      void (async () => {
        try {
          const request = createNodeRequest(req, config.appBaseUrl, abortController.signal);
          const response = await app.fetch(request);
          await writeNodeResponse(response, res, req.method);
          console.info(
            JSON.stringify({
              ts: new Date().toISOString(),
              level: 'info',
              event: 'http_request',
              method,
              path: pathOnly,
              status: response.status,
              duration_ms: Date.now() - startedAt,
            }),
          );
        } catch {
          console.error(
            JSON.stringify({
              ts: new Date().toISOString(),
              level: 'error',
              event: 'http_unhandled_error',
              method,
              path: pathOnly,
              status: 500,
              duration_ms: Date.now() - startedAt,
            }),
          );
          if (!res.headersSent && !res.writableEnded) {
            res.statusCode = 500;
            res.setHeader('content-type', 'application/json');
          }
          if (!res.writableEnded) {
            res.end(
              res.headersSent ? undefined : JSON.stringify({ error: 'Internal Server Error' }),
            );
          }
        } finally {
          res.off('close', onClose);
          req.off('aborted', onAbort);
        }
      })();
    });

    await new Promise<void>((resolve, reject) => {
      const onError = (error: Error): void => {
        reject(error);
      };
      server.once('error', onError);
      server.listen(config.port, config.host, () => {
        server.off('error', onError);
        resolve();
      });
    });

    const address = server.address() as AddressInfo;
    console.info(
      JSON.stringify({
        ts: new Date().toISOString(),
        level: 'info',
        event: 'gateway_listening',
        host: config.host,
        port: address.port,
        app_base_url: config.appBaseUrl,
      }),
    );
    let stopPromise: Promise<void> | undefined;

    const stop = (): Promise<void> => {
      if (stopPromise === undefined) {
        stopPromise = (async () => {
          await new Promise<void>((resolve) => {
            server.close(() => {
              resolve();
            });
          });
          await storage.close();
        })();
      }
      return stopPromise;
    };

    return {
      config,
      storage,
      server,
      port: address.port,
      stop,
    };
  } catch (error) {
    await storage.close();
    throw error;
  }
}

/**
 * Starts the Node.js 26 gateway process and attaches `SIGINT`/`SIGTERM` handlers
 * for clean HTTP and SQLite WAL teardown.
 */
export async function runGatewayProcess(
  env: GatewayEnvInput = process.env,
  signalTarget: SignalTarget = process,
): Promise<NodeGatewayServerHandle> {
  const handle = await createNodeGatewayServer({ env });

  const shutdown = (): void => {
    signalTarget.off('SIGINT', shutdown);
    signalTarget.off('SIGTERM', shutdown);
    void handle.stop();
  };

  signalTarget.on('SIGINT', shutdown);
  signalTarget.on('SIGTERM', shutdown);

  return handle;
}
