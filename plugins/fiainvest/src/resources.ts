import { UpstreamClientError, type ResourceDefinition } from '@mcphub/core';
import { FIAINVEST_PLUGIN_SLUG, type FiaInvestClient } from './client.js';

/** Canonical list of the 8 passive context resource URIs exposed by FIA Invest. */
export const FIAINVEST_RESOURCE_URIS = [
  'fiainvest://notificacoes/recentes',
  'fiainvest://dashboard/resumo',
  'fiainvest://carteiras/posicoes',
  'fiainvest://posicoes/eventos',
  'fiainvest://ranking/ia-atual',
  'fiainvest://configuracoes/parametros',
  'fiainvest://mercado/calendario',
  'fiainvest://opcoes/vencimentos',
] as const;

/** Union of the 8 canonical `fiainvest://*` resource URIs. */
export type FiaInvestResourceUri = (typeof FIAINVEST_RESOURCE_URIS)[number];

interface ResourceSpec {
  readonly uri: FiaInvestResourceUri;
  readonly name: string;
  readonly description: string;
  readonly fetchPayload: (client: FiaInvestClient, signal?: AbortSignal) => Promise<unknown>;
}

const RESOURCE_SPECS: readonly ResourceSpec[] = [
  {
    uri: 'fiainvest://notificacoes/recentes',
    name: 'Notificações Recentes',
    description:
      'Últimas notificações e alertas não lidos gerados pela plataforma FIA Invest (delta hedge, percentil >= 80%, vencimentos).',
    fetchPayload: (client, signal) =>
      client.get('/api/user/communications/', { type: 'unread' }, signal),
  },
  {
    uri: 'fiainvest://dashboard/resumo',
    name: 'Resumo do Dashboard',
    description:
      'Resultado parcial do dia, fluxo de caixa projetado D0/D1/D2 e histórico de evolução patrimonial da conta.',
    fetchPayload: async (client, signal) => {
      const [day_partial_result, account_cashflow, account_delta_history] = await Promise.all([
        client.get('/api/wallet/wallets/day_partial_result/', undefined, signal),
        client.get('/api/pnl/account_cashflow/', undefined, signal),
        client.get('/api/pnl/account_delta_history/', undefined, signal),
      ]);
      return { day_partial_result, account_cashflow, account_delta_history };
    },
  },
  {
    uri: 'fiainvest://carteiras/posicoes',
    name: 'Posições das Carteiras',
    description:
      'Lista simplificada de carteiras ativas, posições atuais em custódia e posições em aberto de opções.',
    fetchPayload: async (client, signal) => {
      const [simplified_list, current_positions, account_open_options_positions] =
        await Promise.all([
          client.get('/api/wallet/wallets/simplified_list/', undefined, signal),
          client.get('/api/wallet/current_positions/', undefined, signal),
          client.get('/api/wallet/account_open_options_positions/', undefined, signal),
        ]);
      return { simplified_list, current_positions, account_open_options_positions };
    },
  },
  {
    uri: 'fiainvest://posicoes/eventos',
    name: 'Eventos e Proventos',
    description:
      'Eventos corporativos, dividendos, JCP (datas com/ex/pagamento) e desdobramentos da custódia.',
    fetchPayload: (client, signal) => client.get('/api/wallet/position_events/', undefined, signal),
  },
  {
    uri: 'fiainvest://ranking/ia-atual',
    name: 'Ranking IA Atual',
    description:
      'Tabela atual do modelo preditivo Plurii IA (posição ordinal, percentil) e os 7 clusters dinâmicos.',
    fetchPayload: async (client, signal) => {
      const [ranking_ia_sharpe, clusters] = await Promise.all([
        client.get('/api/plurii_ia/ranking_ia_sharpe/', undefined, signal),
        client.get('/api/plurii_ia/clusters/', undefined, signal),
      ]);
      return { ranking_ia_sharpe, clusters };
    },
  },
  {
    uri: 'fiainvest://configuracoes/parametros',
    name: 'Parâmetros de Personalização',
    description:
      'Parâmetros configurados na conta (percentil de corte de venda, teto de concentração, delta gates e travas).',
    fetchPayload: (client, signal) =>
      client.get('/api/user/personalization_parameters/', undefined, signal),
  },
  {
    uri: 'fiainvest://mercado/calendario',
    name: 'Calendário de Mercado',
    description:
      'Calendário oficial de feriados da B3 e mercados internacionais com contagem de dias úteis.',
    fetchPayload: (client, signal) => client.get('/api/resources/calendar/', undefined, signal),
  },
  {
    uri: 'fiainvest://opcoes/vencimentos',
    name: 'Vencimentos de Opções',
    description: 'Grade oficial de datas de vencimento de opções negociadas na B3.',
    fetchPayload: (client, signal) =>
      client.get('/api/options_income/option_expiration_dates/', undefined, signal),
  },
];

/**
 * Creates the 8 passive `fiainvest://*` MCP {@link ResourceDefinition} entries
 * with `pt-BR` metadata and faithful `application/json` upstream pass-through.
 */
export function createFiaInvestResources(
  client: FiaInvestClient,
  signal?: AbortSignal,
): readonly ResourceDefinition[] {
  return RESOURCE_SPECS.map((spec) => ({
    uri: spec.uri,
    name: spec.name,
    description: spec.description,
    mimeType: 'application/json',
    read: async (requestedUri: string) => {
      if (requestedUri !== spec.uri) {
        throw new UpstreamClientError({
          message: `Unknown FIA Invest resource URI: ${requestedUri}`,
          status: 404,
          pluginSlug: FIAINVEST_PLUGIN_SLUG,
          upstreamEndpoint: requestedUri,
          retryable: false,
        });
      }

      const payload = await spec.fetchPayload(client, signal);
      return [
        {
          uri: spec.uri,
          mimeType: 'application/json',
          text: JSON.stringify(payload),
        },
      ];
    },
  }));
}
