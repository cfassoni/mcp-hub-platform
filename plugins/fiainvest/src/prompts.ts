import type { PromptDefinition, PromptResult } from '@mcphub/core';

/** Canonical list of guided workflow prompt names exposed by FIA Invest. */
export const FIAINVEST_PROMPT_NAMES = ['rotina-diaria-fia', 'analise-cenario-vencimento'] as const;

/** Union of guided prompt names for FIA Invest. */
export type FiaInvestPromptName = (typeof FIAINVEST_PROMPT_NAMES)[number];

function buildDailyRoutinePrompt(args: Readonly<Record<string, string>>): PromptResult {
  const walletName = args.nome_carteira?.trim();
  const walletClause =
    walletName && walletName.length > 0
      ? ` para a carteira "${walletName}" (passe \`nome_carteira: "${walletName}"\`)`
      : '';

  return {
    description:
      'Rotina diária guiada da FIA Invest: notificações, ações de hedge do ciclo de prêmios e cobertura de PUTs.',
    messages: [
      {
        role: 'user',
        content: {
          type: 'text',
          text: [
            `Execute a rotina diária da FIA Invest${walletClause} seguindo exatamente estes passos:`,
            '1. Chame `consultar_notificacoes` com `apenas_nao_lidas: true` para verificar alertas ativos (delta hedge, percentil >= 80%, vencimentos).',
            `2. Chame \`obter_acoes_a_realizar\`${walletName ? ` com \`nome_carteira: "${walletName}"\`` : ''} para listar as ordens de hedge pendentes no ciclo de prêmios.`,
            `3. Chame \`consultar_honrar_puts\`${walletName ? ` com \`nome_carteira: "${walletName}"\`` : ''} para validar o saldo de caixa, garantias e eventuais déficits para honrar PUTs vendidas.`,
            '4. Consolide um relatório executivo direto em 3 tópicos: (a) Alertas Críticos, (b) Ações de Hedge Recomendadas e (c) Solvência para Honrar PUTs, preservando os números originais sem arredondamentos.',
          ].join('\n'),
        },
      },
    ],
  };
}

function buildExpirationScenarioPrompt(args: Readonly<Record<string, string>>): PromptResult {
  const baseTicker = args.base_ticker?.trim();
  const expirationDate = args.expiration_date?.trim();

  const monitorStep =
    baseTicker && baseTicker.length > 0
      ? `2. Chame \`consultar_monitor_opcoes\` com \`base_ticker: "${baseTicker}"\`${
          expirationDate && expirationDate.length > 0
            ? ` e \`expiration_date: "${expirationDate}"\``
            : ' (deixe `expiration_date` omitido para descoberta dinâmica do vencimento mais próximo)'
        } para inspecionar gregas, volatilidade implícita e strikes próximos.`
      : '2. Se precisar inspecionar gregas de algum ativo específico, chame `consultar_monitor_opcoes` informando `base_ticker` (e `expiration_date` opcional).';

  return {
    description:
      'Análise guiada do próximo vencimento de opções B3: estruturas no miolo vs ameaçadas de exercício.',
    messages: [
      {
        role: 'user',
        content: {
          type: 'text',
          text: [
            'Execute a análise de cenário de vencimento de opções na FIA Invest seguindo estes passos:',
            '1. Chame `consultar_exercicio_opcoes` para obter o painel de exercício, ativos ITM e impacto projetado no caixa com e sem ordens de proteção.',
            monitorStep,
            '3. Classifique claramente: (a) Estruturas no miolo (100% de prêmio retido), (b) Estruturas ameaçadas de exercício (ITM/ATM) e (c) Impacto líquido estimado no caixa, preservando os valores exatos retornados pela plataforma.',
          ].join('\n'),
        },
      },
    ],
  };
}

/** Creates the 2 guided `pt-BR` workflow prompts for `@mcphub/plugin-fiainvest`. */
export function createFiaInvestPrompts(): readonly PromptDefinition[] {
  return [
    {
      name: 'rotina-diaria-fia',
      title: 'Rotina Diária FIA Invest',
      description:
        'Executa o checklist diário: notificações não lidas, ações de hedge do ciclo de prêmios e solvência para honrar PUTs.',
      arguments: [
        {
          name: 'nome_carteira',
          description: 'Nome amigável ou UUID opcional da carteira (ex.: "BTG Ações").',
          required: false,
        },
      ],
      get: (args) => Promise.resolve(buildDailyRoutinePrompt(args)),
    },
    {
      name: 'analise-cenario-vencimento',
      title: 'Análise de Cenário de Vencimento',
      description:
        'Analisa o próximo vencimento de opções B3, separando estruturas no miolo (100% de prêmio retido) vs ameaçadas de exercício.',
      arguments: [
        {
          name: 'base_ticker',
          description: 'Ticker do ativo-objeto opcional para inspecionar o monitor de opções.',
          required: false,
        },
        {
          name: 'expiration_date',
          description:
            'Data de vencimento opcional (YYYY-MM-DD); omita para usar o próximo vencimento.',
          required: false,
        },
      ],
      get: (args) => Promise.resolve(buildExpirationScenarioPrompt(args)),
    },
  ];
}
