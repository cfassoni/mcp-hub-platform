/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { UpstreamClientError } from '@mcphub/core';
import { describe, expect, it, vi } from 'vitest';
import {
  DEFAULT_DISCOVERY_CACHE_TTL_MS,
  createFiaInvestClient,
  createFiaInvestDiscovery,
  type FiaInvestFetchFn,
  type SimplifiedWallet,
} from '../src/index.js';

function loadFixture<T>(name: string): T {
  const path = fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
  return JSON.parse(readFileSync(path, 'utf8')) as T;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('TSK-04.2 Dynamic Wallet & Option Expiration Discovery', () => {
  it('resolves wallets by UUID, accent/case-insensitive name, code, unique substring, and default active wallet with TTL cache', async () => {
    const walletsFixture = loadFixture<SimplifiedWallet[]>('simplified-list.json');
    let nowMs = Date.parse('2026-12-01T10:00:00.000Z');
    let fetchCount = 0;

    const fetchFn = vi.fn<FiaInvestFetchFn>((input) => {
      fetchCount += 1;
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      expect(url).toContain('/api/wallet/wallets/simplified_list/');
      return Promise.resolve(jsonResponse(walletsFixture));
    });

    const client = createFiaInvestClient({
      fetchFn,
      tokens: { access: 'tok', refresh: 'ref' },
      now: () => nowMs,
    });
    const discovery = createFiaInvestDiscovery(client, { now: () => nowMs });
    expect(DEFAULT_DISCOVERY_CACHE_TTL_MS).toBe(300_000);

    // 1. Default omitted nameOrId -> first active wallet
    const defaultWallet = await discovery.resolveWallet();
    expect(defaultWallet.id).toBe('201a2745-be0d-4c73-9a86-6c1468aa2a80');
    expect(fetchCount).toBe(1);

    // 2. Exact UUID, accent/case-insensitive name, code, and unique substring hit cache
    expect((await discovery.resolveWallet('2bdb4b9d-ec6a-4faf-8863-4d76e484612d')).name).toBe(
      'BTG Caixa',
    );
    expect((await discovery.resolveWallet('  btg acoes ')).id).toBe(
      '201a2745-be0d-4c73-9a86-6c1468aa2a80',
    );
    expect((await discovery.resolveWallet('xp_div')).name).toBe('XP Dividendos');
    expect((await discovery.resolveWallet('dividendos')).id).toBe(
      '61707c0c-4a3c-4bdd-8e0c-57e709c7d052',
    );
    expect(fetchCount).toBe(1);

    // 3. TTL expiry or forceRefresh triggers re-fetch; walletType scopes query & cache key
    nowMs += DEFAULT_DISCOVERY_CACHE_TTL_MS + 1;
    await discovery.listWallets();
    expect(fetchCount).toBe(2);

    await discovery.listWallets({ forceRefresh: true, walletType: 'stocks' });
    expect(fetchCount).toBe(3);
    expect(fetchFn.mock.calls[2]?.[0]).toContain('wallet_type=stocks');
  });

  it('fails closed on unknown, inactive, or ambiguous wallet names and empty active lists', async () => {
    const walletsFixture = loadFixture<SimplifiedWallet[]>('simplified-list.json');
    let currentPayload: unknown = { results: walletsFixture };

    const client = createFiaInvestClient({
      fetchFn: vi.fn<FiaInvestFetchFn>(() => Promise.resolve(jsonResponse(currentPayload))),
      tokens: { access: 'tok', refresh: 'ref' },
    });
    const discovery = createFiaInvestDiscovery(client, { cacheTtlMs: 0 });

    // Inactive wallet is excluded from active discovery
    await expect(discovery.resolveWallet('Carteira Antiga')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 404,
      pluginSlug: 'fiainvest',
    });

    // Ambiguous substring ('BTG' matches both 'BTG Ações' and 'BTG Caixa') -> 400
    await expect(discovery.resolveWallet('BTG')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 400,
    });

    // Empty / invalid upstream payload -> 404
    currentPayload = { results: [] };
    await expect(discovery.resolveWallet()).rejects.toBeInstanceOf(UpstreamClientError);

    currentPayload = { unexpected: true };
    await expect(discovery.listWallets()).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 502,
    });
  });

  it('discovers and sorts B3 option expiration dates and resolves nearest upcoming date without guessing', async () => {
    const datesFixture = loadFixture<string[]>('option-expiration-dates.json');
    let payload: unknown = datesFixture;
    let fetchCount = 0;

    const client = createFiaInvestClient({
      fetchFn: vi.fn<FiaInvestFetchFn>((input) => {
        fetchCount += 1;
        const url =
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
        expect(url).toContain('/api/options_income/option_expiration_dates/');
        return Promise.resolve(jsonResponse(payload));
      }),
      tokens: { access: 'tok', refresh: 'ref' },
    });

    const discovery = createFiaInvestDiscovery(client, {
      now: () => Date.parse('2026-12-01T15:00:00.000Z'),
    });

    const sorted = await discovery.listOptionExpirationDates();
    expect(sorted).toEqual(['2026-11-20', '2026-12-18', '2027-01-15', '2027-02-19']);
    expect(fetchCount).toBe(1);

    // Default referenceDate = 2026-12-01 -> nearest >= 2026-12-01 is 2026-12-18
    expect(await discovery.resolveNearestExpirationDate()).toBe('2026-12-18');
    // Exact boundary match on expiration day
    expect(await discovery.resolveNearestExpirationDate('2027-01-15')).toBe('2027-01-15');
    expect(fetchCount).toBe(1);

    // Supports wrapped object responses ({ expiration_dates } and { results: [{ expiration_date }] })
    payload = { expiration_dates: ['2027-03-19', '2027-02-19'] };
    expect(await discovery.listOptionExpirationDates({ forceRefresh: true })).toEqual([
      '2027-02-19',
      '2027-03-19',
    ]);

    payload = { results: [{ expiration_date: '2027-04-16' }, { date: '2027-03-19' }, 'invalid'] };
    expect(await discovery.listOptionExpirationDates({ forceRefresh: true })).toEqual([
      '2027-03-19',
      '2027-04-16',
    ]);

    // No upcoming expiration dates -> 404 UpstreamClientError (never guesses)
    await expect(discovery.resolveNearestExpirationDate('2028-01-01')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 404,
      pluginSlug: 'fiainvest',
    });

    // Invalid referenceDate syntax -> 400 UpstreamClientError
    await expect(discovery.resolveNearestExpirationDate('18/12/2026')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 400,
    });

    // Malformed expiration payload -> 502 UpstreamClientError
    payload = { unexpected: true };
    await expect(discovery.listOptionExpirationDates({ forceRefresh: true })).rejects.toMatchObject(
      {
        name: 'UpstreamClientError',
        status: 502,
      },
    );
  });

  it('keeps plugins/fiainvest/src/discovery.ts free of node:*, process.env, Buffer, and /* v8 ignore */', () => {
    const discoveryPath = fileURLToPath(new URL('../src/discovery.ts', import.meta.url));
    const source = readFileSync(discoveryPath, 'utf8');
    expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
    expect(source).not.toMatch(/\bprocess\.env\b/);
    expect(source).not.toMatch(/\bBuffer\b/);
    expect(source).not.toMatch(/v8 ignore/);
  });
});
