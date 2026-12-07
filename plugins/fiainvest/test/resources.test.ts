/// <reference types="node" />
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { UpstreamClientError } from '@mcphub/core';
import { describe, expect, it, vi } from 'vitest';
import {
  FIAINVEST_RESOURCE_URIS,
  createFiaInvestClient,
  createFiaInvestResources,
  createUpstreamOriginGuard,
  type FiaInvestFetchFn,
} from '../src/index.js';

function loadFixture(name: string): unknown {
  const path = fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url));
  return JSON.parse(readFileSync(path, 'utf8')) as unknown;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

describe('TSK-04.3 8 Passive Context Resources (fiainvest://*)', () => {
  it('exposes all 8 canonical fiainvest://* URIs with pt-BR metadata and application/json pass-through', async () => {
    const fixtureByPath: Readonly<Record<string, unknown>> = {
      '/api/user/communications/': loadFixture('communications-unread.json'),
      '/api/wallet/wallets/day_partial_result/': loadFixture('day-partial-result.json'),
      '/api/pnl/account_cashflow/': loadFixture('account-cashflow.json'),
      '/api/pnl/account_delta_history/': loadFixture('account-delta-history.json'),
      '/api/wallet/wallets/simplified_list/': loadFixture('simplified-list.json'),
      '/api/wallet/current_positions/': loadFixture('current-positions.json'),
      '/api/wallet/account_open_options_positions/': loadFixture('account-open-options.json'),
      '/api/wallet/position_events/': loadFixture('position-events.json'),
      '/api/plurii_ia/ranking_ia_sharpe/': loadFixture('ranking-ia-sharpe.json'),
      '/api/plurii_ia/clusters/': loadFixture('clusters.json'),
      '/api/user/personalization_parameters/': loadFixture('personalization-parameters.json'),
      '/api/resources/calendar/': loadFixture('calendar.json'),
      '/api/options_income/option_expiration_dates/': loadFixture('option-expiration-dates.json'),
    };

    const requestedUrls: string[] = [];
    const client = createFiaInvestClient({
      tokens: { access: 'tok', refresh: 'ref' },
      originGuard: createUpstreamOriginGuard({
        maxConcurrency: 5,
        minDelayMs: 0,
        maxDelayMs: 0,
        sleep: () => Promise.resolve(),
      }),
      fetchFn: vi.fn<FiaInvestFetchFn>((input) => {
        const url = new URL(
          typeof input === 'string' ? input : input instanceof URL ? input.href : input.url,
        );
        requestedUrls.push(url.pathname + url.search);
        const body = fixtureByPath[url.pathname];
        if (body === undefined) {
          return Promise.resolve(jsonResponse({ detail: 'Not found' }, 404));
        }
        return Promise.resolve(jsonResponse(body));
      }),
    });

    const resources = createFiaInvestResources(client);
    expect(resources).toHaveLength(8);
    expect(FIAINVEST_RESOURCE_URIS).toHaveLength(8);
    expect(resources.map((r) => r.uri)).toEqual([...FIAINVEST_RESOURCE_URIS]);

    for (const resource of resources) {
      expect(resource.mimeType).toBe('application/json');
      expect(resource.description?.length).toBeGreaterThan(10);

      const contents = await resource.read(resource.uri);
      expect(contents).toHaveLength(1);
      expect(contents[0]).toMatchObject({
        uri: resource.uri,
        mimeType: 'application/json',
      });
      const parsed = JSON.parse((contents[0] as { text: string }).text) as unknown;
      expect(parsed).toBeDefined();
    }

    expect(requestedUrls).toContain('/api/user/communications/?type=unread');

    // Verify pass-through fidelity on composite dashboard resource
    const dashboard = resources.find((r) => r.uri === 'fiainvest://dashboard/resumo')!;
    const dashJson = JSON.parse(
      ((await dashboard.read(dashboard.uri))[0] as { text: string }).text,
    ) as Record<string, unknown>;
    expect(dashJson.day_partial_result).toEqual(loadFixture('day-partial-result.json'));
    expect(dashJson.account_cashflow).toEqual(loadFixture('account-cashflow.json'));
    expect(dashJson.account_delta_history).toEqual(loadFixture('account-delta-history.json'));

    // Wrong URI passed to read() fails closed with 404 UpstreamClientError
    await expect(dashboard.read('fiainvest://wrong/uri')).rejects.toMatchObject({
      name: 'UpstreamClientError',
      status: 404,
      pluginSlug: 'fiainvest',
    });
  });

  it('propagates sanitized UpstreamClientError when upstream fails', async () => {
    const client = createFiaInvestClient({
      tokens: { access: 'tok', refresh: 'ref' },
      fetchFn: vi.fn<FiaInvestFetchFn>(() =>
        Promise.resolve(jsonResponse({ detail: 'Upstream down' }, 503)),
      ),
    });

    const resources = createFiaInvestResources(client);
    await expect(resources[0]!.read(resources[0]!.uri)).rejects.toBeInstanceOf(UpstreamClientError);
  });

  it('keeps plugins/fiainvest/src/resources.ts free of node:*, process.env, Buffer, and /* v8 ignore */', () => {
    const resourcesPath = fileURLToPath(new URL('../src/resources.ts', import.meta.url));
    const source = readFileSync(resourcesPath, 'utf8');
    expect(source).not.toMatch(/['"]node:[^'"]+['"]/);
    expect(source).not.toMatch(/\bprocess\.env\b/);
    expect(source).not.toMatch(/\bBuffer\b/);
    expect(source).not.toMatch(/v8 ignore/);
  });
});
