/// <reference types="node" />
import { EventEmitter } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import type { IncomingMessage, ServerResponse } from 'node:http';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Hono } from 'hono';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { formatSessionCookie } from '../src/config.js';
import {
  createNodeGatewayServer,
  createNodeRequest,
  runGatewayProcess,
  writeNodeResponse,
  type NodeGatewayServerHandle,
  type SignalTarget,
} from '../src/node-server.js';

const SYNTHETIC_KEY_HEX = '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

const activeHandles: NodeGatewayServerHandle[] = [];

afterEach(async () => {
  vi.unstubAllEnvs();
  while (activeHandles.length > 0) {
    const handle = activeHandles.pop();
    if (handle) {
      await handle.stop();
    }
  }
});

describe('Node.js 26 HTTP server adapter for @mcphub/gateway', () => {
  it('serves GET and HEAD /health on ephemeral port with file-backed SQLite and idempotent stop', async () => {
    const tempDir = mkdtempSync(join(tmpdir(), 'mcphub-gw-'));
    const dbPath = join(tempDir, 'gateway.sqlite');

    try {
      const handle = await createNodeGatewayServer({
        env: {
          HOST: '127.0.0.1',
          PORT: '0',
          APP_BASE_URL: 'https://staging.example.com',
          SQLITE_PATH: dbPath,
          ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
        },
      });
      activeHandles.push(handle);

      expect(handle.port).toBeGreaterThan(0);

      const getRes = await fetch(`http://127.0.0.1:${handle.port}/health`);
      expect(getRes.status).toBe(200);
      await expect(getRes.json()).resolves.toEqual({
        status: 'ok',
        service: 'mcp-hub-platform',
      });

      const headRes = await fetch(`http://127.0.0.1:${handle.port}/health`, { method: 'HEAD' });
      expect(headRes.status).toBe(200);
      expect(await headRes.text()).toBe('');

      await handle.stop();
      await handle.stop();
    } finally {
      while (activeHandles.length > 0) {
        const handle = activeHandles.pop();
        if (handle) {
          await handle.stop();
        }
      }
      rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('derives Request.url strictly from APP_BASE_URL, forwards POST bodies, and preserves multiple Set-Cookie headers', async () => {
    const handle = await createNodeGatewayServer({
      env: {
        HOST: '127.0.0.1',
        PORT: '0',
        APP_BASE_URL: 'https://prod.example.com',
        SQLITE_PATH: ':memory:',
        ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
      },
      createGatewayApp: () => {
        const app = new Hono();
        app.post('/oauth/echo', async (c) => {
          const payload = (await c.req.json()) as { token: string };
          c.header('set-cookie', formatSessionCookie(payload.token, 3600), { append: true });
          c.header('set-cookie', 'csrf_hint=1; Path=/; Secure; SameSite=Lax', { append: true });
          return c.json({
            observedUrl: c.req.url,
            multiHeaderObserved: c.req.header('x-multi'),
            received: payload,
          });
        });
        return app;
      },
    });
    activeHandles.push(handle);

    const response = await fetch(`http://127.0.0.1:${handle.port}/oauth/echo?client_id=chatgpt`, {
      method: 'POST',
      headers: [
        ['content-type', 'application/json'],
        ['x-forwarded-host', 'evil.attacker'],
        ['x-forwarded-proto', 'http'],
        ['x-multi', 'alpha'],
        ['x-multi', 'beta'],
      ],
      body: JSON.stringify({ token: 'tok_abc_123' }),
    });

    expect(response.status).toBe(200);
    await expect(response.json()).resolves.toEqual({
      observedUrl: 'https://prod.example.com/oauth/echo?client_id=chatgpt',
      multiHeaderObserved: 'alpha, beta',
      received: { token: 'tok_abc_123' },
    });

    const setCookies = response.headers.getSetCookie();
    expect(setCookies).toHaveLength(2);
    expect(setCookies[0]).toBe(
      'mcphub_session=tok_abc_123; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Lax',
    );
    expect(setCookies[1]).toBe('csrf_hint=1; Path=/; Secure; SameSite=Lax');
  });

  it('handles unhandled app errors safely with 500 JSON and handles null response bodies', async () => {
    const handle = await createNodeGatewayServer({
      env: {
        HOST: '127.0.0.1',
        PORT: '0',
        APP_BASE_URL: 'https://prod.example.com',
        SQLITE_PATH: ':memory:',
        ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
      },
      createGatewayApp: () =>
        ({
          fetch: async (request: Request): Promise<Response> => {
            if (new URL(request.url).pathname === '/boom') {
              throw new Error('Unhandled adapter boom');
            }
            return new Response(null, { status: 204 });
          },
        }) as unknown as Hono,
    });
    activeHandles.push(handle);

    const boomRes = await fetch(`http://127.0.0.1:${handle.port}/boom`);
    expect(boomRes.status).toBe(500);
    await expect(boomRes.json()).resolves.toEqual({ error: 'Internal Server Error' });

    const emptyRes = await fetch(`http://127.0.0.1:${handle.port}/empty`);
    expect(emptyRes.status).toBe(204);
    expect(await emptyRes.text()).toBe('');
  });

  it('closes storage if server binding fails and exercises createNodeRequest/writeNodeResponse edge cases', async () => {
    const occupied = await createNodeGatewayServer({
      env: {
        HOST: '127.0.0.1',
        PORT: '0',
        APP_BASE_URL: 'https://prod.example.com',
        SQLITE_PATH: ':memory:',
        ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
      },
    });
    activeHandles.push(occupied);

    await expect(
      createNodeGatewayServer({
        env: {
          HOST: '127.0.0.1',
          PORT: String(occupied.port),
          APP_BASE_URL: 'https://prod.example.com',
          SQLITE_PATH: ':memory:',
          ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
        },
      }),
    ).rejects.toThrow();

    const syntheticReq = {
      headers: {
        'x-array': ['one', 'two'],
        'x-omit': undefined,
        host: 'spoofed.internal',
      },
    } as unknown as IncomingMessage;

    const built = createNodeRequest(syntheticReq, 'https://staging.example.com');
    expect(built.method).toBe('GET');
    expect(built.url).toBe('https://staging.example.com/');
    expect(built.headers.get('x-array')).toBe('one, two');
    expect(built.headers.get('x-omit')).toBeNull();

    const mockRes = {
      statusCode: 0,
      headers: new Map<string, string | string[]>(),
      chunks: [] as Uint8Array[],
      ended: false,
      setHeader(name: string, val: string | string[]) {
        this.headers.set(name, val);
      },
      write(chunk: Uint8Array) {
        this.chunks.push(chunk);
        return true;
      },
      end() {
        this.ended = true;
      },
    };

    await writeNodeResponse(
      new Response('hello', { status: 200, headers: { 'content-type': 'text/plain' } }),
      mockRes as unknown as ServerResponse,
      'GET',
    );
    expect(mockRes.statusCode).toBe(200);
    expect(mockRes.ended).toBe(true);
    expect(Buffer.concat(mockRes.chunks).toString('utf8')).toBe('hello');
  });

  it('starts via runGatewayProcess and shuts down gracefully on SIGTERM/SIGINT', async () => {
    const emitter = new EventEmitter();
    const signalTarget: SignalTarget = {
      on: (event, listener) => emitter.on(event, listener),
      off: (event, listener) => emitter.off(event, listener),
    };

    const handle = await runGatewayProcess(
      {
        HOST: '127.0.0.1',
        PORT: '0',
        APP_BASE_URL: 'https://staging.example.com',
        SQLITE_PATH: ':memory:',
        ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
      },
      signalTarget,
    );
    activeHandles.push(handle);

    expect(emitter.listenerCount('SIGINT')).toBe(1);
    expect(emitter.listenerCount('SIGTERM')).toBe(1);

    emitter.emit('SIGTERM');
    await new Promise((resolve) => setTimeout(resolve, 25));

    expect(emitter.listenerCount('SIGINT')).toBe(0);
    expect(emitter.listenerCount('SIGTERM')).toBe(0);
    await expect(handle.storage.getUserById('user-1')).rejects.toThrow();
  });

  it('defaults to process.env when createNodeGatewayServer options are omitted', async () => {
    vi.stubEnv('HOST', '127.0.0.1');
    vi.stubEnv('PORT', '0');
    vi.stubEnv('APP_BASE_URL', 'https://staging.example.com');
    vi.stubEnv('SQLITE_PATH', ':memory:');
    vi.stubEnv('ENCRYPTION_MASTER_KEY', SYNTHETIC_KEY_HEX);

    const handle = await createNodeGatewayServer();
    activeHandles.push(handle);

    expect(handle.port).toBeGreaterThan(0);
    expect(handle.config.appBaseUrl).toBe('https://staging.example.com');
  });

  it('attaches AbortSignal in createNodeRequest and aborts on client disconnect without premature abort on POST body close', async () => {
    const syntheticReq = {
      headers: { host: 'staging.example.com' },
    } as unknown as IncomingMessage;
    const ac = new AbortController();
    const built = (
      createNodeRequest as (
        req: IncomingMessage,
        appBaseUrl: string,
        signal?: AbortSignal,
      ) => Request
    )(syntheticReq, 'https://staging.example.com', ac.signal);

    expect(built.signal.aborted).toBe(false);
    ac.abort();
    expect(built.signal.aborted).toBe(true);

    let sseSignalAbortedResolve: ((aborted: boolean) => void) | undefined;
    const sseSignalAborted = new Promise<boolean>((resolve) => {
      sseSignalAbortedResolve = resolve;
    });

    const handle = await createNodeGatewayServer({
      env: {
        HOST: '127.0.0.1',
        PORT: '0',
        APP_BASE_URL: 'https://prod.example.com',
        SQLITE_PATH: ':memory:',
        ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
      },
      createGatewayApp: () => {
        const app = new Hono();
        app.post('/post-check', async (c) => {
          const text = await c.req.text();
          await new Promise((resolve) => setTimeout(resolve, 20));
          return c.json({ text, aborted: c.req.raw.signal.aborted });
        });
        app.get('/sse-disconnect', (c) => {
          c.req.raw.signal.addEventListener(
            'abort',
            () => {
              sseSignalAbortedResolve?.(true);
            },
            { once: true },
          );
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              controller.enqueue(new TextEncoder().encode(': connected\n\n'));
            },
          });
          return new Response(stream, {
            status: 200,
            headers: { 'content-type': 'text/event-stream; charset=utf-8' },
          });
        });
        return app;
      },
    });
    activeHandles.push(handle);

    const postRes = await fetch(`http://127.0.0.1:${handle.port}/post-check`, {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: 'hello-body',
    });
    expect(postRes.status).toBe(200);
    await expect(postRes.json()).resolves.toEqual({ text: 'hello-body', aborted: false });

    const clientAc = new AbortController();
    const sseRes = await fetch(`http://127.0.0.1:${handle.port}/sse-disconnect`, {
      signal: clientAc.signal,
    });
    const reader = sseRes.body!.getReader();
    await reader.read();
    clientAc.abort();

    const abortedInTime = await Promise.race([
      sseSignalAborted,
      new Promise<boolean>((resolve) => setTimeout(() => resolve(false), 300)),
    ]);
    expect(abortedInTime).toBe(true);
  });

  it('guards writeNodeResponse when headersSent/writableEnded/destroyed and cancels reader on mid-stream disconnect', async () => {
    for (const guardFlag of ['headersSent', 'writableEnded', 'destroyed'] as const) {
      let bodyCanceled = false;
      const stream = new ReadableStream<Uint8Array>({
        cancel() {
          bodyCanceled = true;
        },
      });
      const guardedRes = {
        statusCode: 0,
        headersSent: guardFlag === 'headersSent',
        writableEnded: guardFlag === 'writableEnded',
        destroyed: guardFlag === 'destroyed',
        setHeader() {
          throw new Error('ERR_HTTP_HEADERS_SENT');
        },
        write() {
          throw new Error('ERR_STREAM_WRITE_AFTER_END');
        },
        end() {
          throw new Error('ERR_STREAM_END_AFTER_END');
        },
      };

      await expect(
        writeNodeResponse(
          new Response(stream, { status: 200, headers: { 'content-type': 'text/plain' } }),
          guardedRes as unknown as ServerResponse,
          'GET',
        ),
      ).resolves.toBeUndefined();
      expect(bodyCanceled).toBe(true);
    }

    let readerCanceled = false;
    let pullCount = 0;
    const midDisconnectStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        pullCount += 1;
        if (pullCount === 1) {
          controller.enqueue(new TextEncoder().encode('chunk-1'));
          return;
        }
        controller.enqueue(new TextEncoder().encode('chunk-2'));
      },
      cancel() {
        readerCanceled = true;
      },
    });

    const disconnectRes = {
      statusCode: 0,
      headersSent: false,
      writableEnded: false,
      destroyed: false,
      ended: false,
      setHeader() {},
      write() {
        this.destroyed = true;
        return false;
      },
      end() {
        this.ended = true;
      },
    };

    await writeNodeResponse(
      new Response(midDisconnectStream, { status: 200 }),
      disconnectRes as unknown as ServerResponse,
      'GET',
    );
    expect(readerCanceled).toBe(true);
    expect(disconnectRes.ended).toBe(false);

    let preWriteCanceled = false;
    const preWriteRes = {
      statusCode: 0,
      headersSent: false,
      writableEnded: false,
      destroyed: false,
      written: false,
      setHeader() {},
      write() {
        this.written = true;
        return true;
      },
      end() {},
    };
    const preWriteStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        preWriteRes.destroyed = true;
        controller.enqueue(new TextEncoder().encode('late-chunk'));
      },
      cancel() {
        preWriteCanceled = true;
      },
    });
    await writeNodeResponse(
      new Response(preWriteStream, { status: 200 }),
      preWriteRes as unknown as ServerResponse,
      'GET',
    );
    expect(preWriteCanceled).toBe(true);
    expect(preWriteRes.written).toBe(false);
  });

  it('calls setTimeout(0) and flushHeaders() for text/event-stream responses before reading chunks', async () => {
    const events: string[] = [];
    const sseStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        events.push('pull');
        controller.enqueue(new TextEncoder().encode(': ping\n\n'));
        controller.close();
      },
    });

    const sseMockRes = {
      statusCode: 0,
      headersSent: false,
      writableEnded: false,
      destroyed: false,
      setHeader() {},
      setTimeout(msecs: number) {
        events.push(`setTimeout:${msecs}`);
        return this;
      },
      flushHeaders() {
        events.push('flushHeaders');
      },
      write() {
        events.push('write');
        return true;
      },
      end() {
        events.push('end');
      },
    };

    await writeNodeResponse(
      new Response(sseStream, {
        status: 200,
        headers: { 'content-type': 'text/event-stream; charset=utf-8' },
      }),
      sseMockRes as unknown as ServerResponse,
      'GET',
    );

    expect(events).toContain('setTimeout:0');
    expect(events).toContain('flushHeaders');
    expect(events.indexOf('setTimeout:0')).toBeLessThan(events.indexOf('write'));
    expect(events.indexOf('flushHeaders')).toBeLessThan(events.indexOf('write'));
  });

  it('does not throw ERR_HTTP_HEADERS_SENT in createServer catch block when stream errors after headers are sent', async () => {
    const unhandledErrors: unknown[] = [];
    const onUnhandledRejection = (reason: unknown): void => {
      unhandledErrors.push(reason);
    };
    process.on('unhandledRejection', onUnhandledRejection);

    try {
      const handle = await createNodeGatewayServer({
        env: {
          HOST: '127.0.0.1',
          PORT: '0',
          APP_BASE_URL: 'https://prod.example.com',
          SQLITE_PATH: ':memory:',
          ENCRYPTION_MASTER_KEY: SYNTHETIC_KEY_HEX,
        },
        createGatewayApp: () => {
          const app = new Hono();
          app.get('/stream-boom', () => {
            let step = 0;
            const stream = new ReadableStream<Uint8Array>({
              pull(controller) {
                step += 1;
                if (step === 1) {
                  controller.enqueue(new TextEncoder().encode('partial-chunk'));
                  return;
                }
                controller.error(new Error('mid-stream failure'));
              },
            });
            return new Response(stream, {
              status: 200,
              headers: { 'content-type': 'text/plain' },
            });
          });
          app.get('/health', (c) => c.json({ ok: true }));
          return app;
        },
      });
      activeHandles.push(handle);

      try {
        const res = await fetch(`http://127.0.0.1:${handle.port}/stream-boom`, {
          signal: AbortSignal.timeout(300),
        });
        await res.text();
      } catch {
        // Expected socket reset / stream error / timeout on client side
      } finally {
        handle.server.closeAllConnections();
      }

      await new Promise((resolve) => setTimeout(resolve, 30));
      expect(unhandledErrors).toEqual([]);

      const healthRes = await fetch(`http://127.0.0.1:${handle.port}/health`);
      expect(healthRes.status).toBe(200);
    } finally {
      process.off('unhandledRejection', onUnhandledRejection);
    }
  });
});
