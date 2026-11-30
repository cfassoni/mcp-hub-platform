import { lookup as defaultDnsLookup } from 'node:dns/promises';
import type { ClientRequest, IncomingMessage } from 'node:http';
import { request as defaultHttpsRequest, type RequestOptions } from 'node:https';
import { Readable } from 'node:stream';
import { CimdValidationError, type CimdFetchFn } from './oauth/cimd.js';
import { assertPublicHttpsUrl, isPublicUnicastIp } from './oauth/ssrf.js';

/** Single resolved DNS address entry returned by `node:dns/promises` lookup. */
export interface DnsLookupAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

/** Injectable DNS lookup signature returning all A/AAAA records verbatim. */
export type DnsLookupFn = (
  hostname: string,
  options: { readonly all: true; readonly verbatim: true },
) => Promise<readonly DnsLookupAddress[]>;

/** Injectable `node:https.request` signature for deterministic socket-pinning tests. */
export type HttpsRequestFn = (
  options: RequestOptions,
  callback: (res: IncomingMessage) => void,
) => ClientRequest;

/** Dependency overrides for {@link createNodeSsrfFetch}. */
export interface NodeSsrfFetchOptions {
  readonly lookup?: DnsLookupFn;
  readonly httpsRequest?: HttpsRequestFn;
}

const NULL_BODY_STATUSES = new Set([204, 205, 304]);

function toOutgoingHeaders(headersInit: RequestInit['headers']): Record<string, string> {
  const headers = new Headers(headersInit);
  const record: Record<string, string> = {};
  headers.forEach((value, key) => {
    record[key] = value;
  });
  return record;
}

function toWebHeaders(rawHeaders: IncomingMessage['headers']): Headers {
  const headers = new Headers();
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (Array.isArray(value)) {
      for (const item of value) {
        headers.append(key, item);
      }
    } else if (value !== undefined) {
      headers.set(key, value);
    }
  }
  return headers;
}

/**
 * Creates a Node.js 26 Anti-SSRF `CimdFetchFn` that resolves all A/AAAA DNS records upfront,
 * verifies every returned IP via {@link isPublicUnicastIp}, and pins the TLS/TCP socket to the
 * validated IP(s) while preserving SNI `servername` and `rejectUnauthorized: true`.
 */
export function createNodeSsrfFetch(options?: NodeSsrfFetchOptions): CimdFetchFn {
  const lookup: DnsLookupFn = options?.lookup ?? (defaultDnsLookup as unknown as DnsLookupFn);
  const httpsRequest: HttpsRequestFn = options?.httpsRequest ?? defaultHttpsRequest;

  return async (input: string, init?: RequestInit): Promise<Response> => {
    const signal = init?.signal;
    if (signal?.aborted) {
      throw new CimdValidationError('FETCH_ABORTED', 'CIMD metadata fetch was aborted');
    }

    const url = assertPublicHttpsUrl(new URL(input));
    const isBracketedIpv6 = url.hostname.startsWith('[') && url.hostname.endsWith(']');
    const connectHost = isBracketedIpv6 ? url.hostname.slice(1, -1) : url.hostname;
    const isIpLiteral = isBracketedIpv6 || isPublicUnicastIp(url.hostname);

    let pinnedAddresses: DnsLookupAddress[];
    if (isBracketedIpv6) {
      pinnedAddresses = [{ address: connectHost, family: 6 }];
    } else if (isPublicUnicastIp(url.hostname)) {
      pinnedAddresses = [{ address: url.hostname, family: 4 }];
    } else {
      let resolved: readonly DnsLookupAddress[];
      try {
        resolved = await lookup(url.hostname, { all: true, verbatim: true });
      } catch {
        throw new CimdValidationError(
          'DNS_RESOLUTION_FAILED',
          'CIMD hostname DNS resolution failed',
        );
      }

      if (resolved.length === 0) {
        throw new CimdValidationError(
          'DNS_RESOLUTION_FAILED',
          'CIMD hostname DNS resolution failed',
        );
      }

      for (const entry of resolved) {
        if (!isPublicUnicastIp(entry.address)) {
          throw new CimdValidationError(
            'SSRF_BLOCKED',
            'CIMD target host resolved to a non-public IP address',
          );
        }
      }

      pinnedAddresses = resolved.map((entry) => ({
        address: entry.address,
        family: entry.family,
      }));
    }

    if (signal?.aborted) {
      throw new CimdValidationError('FETCH_ABORTED', 'CIMD metadata fetch was aborted');
    }

    const firstPinned = pinnedAddresses[0]!;
    const pinnedLookup: NonNullable<RequestOptions['lookup']> = (
      _hostname,
      lookupOptions,
      callback,
    ) => {
      if (typeof lookupOptions === 'object' && lookupOptions !== null && lookupOptions.all) {
        callback(null, pinnedAddresses);
        return;
      }
      callback(null, firstPinned.address, firstPinned.family);
    };

    const method = (init?.method ?? 'GET').toUpperCase();
    const requestOptions: RequestOptions = {
      hostname: connectHost,
      port: 443,
      path: `${url.pathname}${url.search}`,
      method,
      headers: toOutgoingHeaders(init?.headers),
      ...(isIpLiteral ? {} : { servername: connectHost }),
      rejectUnauthorized: true,
      lookup: pinnedLookup,
    };

    return await new Promise<Response>((resolve, reject) => {
      let settled = false;

      const cleanup = (): void => {
        signal?.removeEventListener('abort', onAbort);
      };

      const onAbort = (): void => {
        if (!settled) {
          settled = true;
          cleanup();
          req.destroy();
          reject(new CimdValidationError('FETCH_ABORTED', 'CIMD metadata fetch was aborted'));
        }
      };

      const req: ClientRequest = httpsRequest(requestOptions, (res) => {
        if (settled) {
          return;
        }
        settled = true;
        cleanup();

        const status = res.statusCode ?? 500;
        const headers = toWebHeaders(res.headers);
        if (NULL_BODY_STATUSES.has(status) || method === 'HEAD') {
          res.resume();
          resolve(new Response(null, { status, headers }));
          return;
        }

        const body = Readable.toWeb(res) as unknown as BodyInit;
        resolve(new Response(body, { status, headers }));
      });

      req.once('error', () => {
        if (!settled) {
          settled = true;
          cleanup();
          reject(new CimdValidationError('FETCH_FAILED', 'CIMD metadata request failed'));
        }
      });

      signal?.addEventListener('abort', onAbort, { once: true });
      req.end();
    });
  };
}
